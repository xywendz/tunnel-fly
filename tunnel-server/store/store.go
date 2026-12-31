// Package store implements the SQLite persistence layer (pure Go, modernc.org/sqlite).
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // avoid SQLITE_BUSY with WAL
	if err := applySchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) DB() *sql.DB  { return s.db }

func applySchema(db *sql.DB) error {
	_, err := db.Exec(`
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','operator','user')),
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  secret_hash TEXT NOT NULL UNIQUE,
  secret_enc TEXT,
  client_id INTEGER,
  owner_user_id INTEGER NOT NULL REFERENCES users(id),
  expires_at TIMESTAMP, status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS token_grants (
  token_id INTEGER NOT NULL REFERENCES tokens(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  PRIMARY KEY (token_id, user_id)
);

CREATE TABLE IF NOT EXISTS clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  host_id TEXT,
  name TEXT NOT NULL, os TEXT, arch TEXT, version TEXT,
  token_id INTEGER REFERENCES tokens(id),
  status TEXT NOT NULL DEFAULT 'offline', last_seen TIMESTAMP, last_ip TEXT,
  created_at TIMESTAMP NOT NULL
);
-- NOTE: idx_clients_host_id is created in migrateSchema() AFTER host_id is
-- added to legacy clients tables; creating it here would fail on old DBs.

CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL REFERENCES clients(id),
  name TEXT NOT NULL,
  protocol TEXT NOT NULL CHECK(protocol IN ('http','ssh','vnc','raw_tcp')),
  local_ip TEXT NOT NULL, local_port INTEGER NOT NULL,
  public_port INTEGER UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 1,
  allowed_cidrs TEXT, max_conn INTEGER, bandwidth_kbps INTEGER,
  created_at TIMESTAMP NOT NULL,
  UNIQUE(client_id, name), UNIQUE(client_id, protocol, local_ip, local_port)
);

CREATE TABLE IF NOT EXISTS client_routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL REFERENCES clients(id),
  name TEXT NOT NULL,
  cidr TEXT NOT NULL,
  port_policy TEXT NOT NULL CHECK(port_policy IN ('all','allow','deny')),
  ports TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL,
  UNIQUE(client_id, name)
);

CREATE TABLE IF NOT EXISTS token_route_acl (
  token_id INTEGER NOT NULL REFERENCES tokens(id),
  client_route_id INTEGER NOT NULL REFERENCES client_routes(id),
  port_policy TEXT NOT NULL CHECK(port_policy IN ('all','allow','deny')),
  ports TEXT,
  PRIMARY KEY (token_id, client_route_id)
);

CREATE TABLE IF NOT EXISTS visitor_sessions (
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  token_id INTEGER NOT NULL REFERENCES tokens(id), client_id INTEGER NOT NULL REFERENCES clients(id),
  remote_ip TEXT, access_mode TEXT NOT NULL DEFAULT 'host_proxy',
  started_at TIMESTAMP NOT NULL, last_seen TIMESTAMP NOT NULL,
  streams_total INTEGER DEFAULT 0, bytes_in INTEGER DEFAULT 0, bytes_out INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id),
  user_id INTEGER NOT NULL REFERENCES users(id), remote_ip TEXT,
  started_at TIMESTAMP NOT NULL, last_seen TIMESTAMP NOT NULL,
  streams_total INTEGER DEFAULT 0, bytes_in INTEGER DEFAULT 0, bytes_out INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TIMESTAMP NOT NULL,
  user_id INTEGER, client_id INTEGER, service_id INTEGER,
  visitor_session_id TEXT, route_id INTEGER, access_mode TEXT,
  request_id TEXT, action TEXT NOT NULL,
  src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, protocol TEXT,
  result TEXT NOT NULL, reason TEXT,
  bytes_in INTEGER DEFAULT 0, bytes_out INTEGER DEFAULT 0, duration_ms INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts);
CREATE INDEX IF NOT EXISTS idx_audit_client ON audit_logs(client_id, ts);
`)
	if err != nil {
		return err
	}
	return migrateSchema(db)
}

// migrateSchema upgrades databases created by older versions in place.
func migrateSchema(db *sql.DB) error {
	if err := addColumnIfMissing(db, "clients", "host_id", "TEXT"); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_clients_host_id ON clients(host_id) WHERE host_id IS NOT NULL`); err != nil {
		return err
	}
	return addColumnIfMissing(db, "tokens", "secret_enc", "TEXT")
}

func addColumnIfMissing(db *sql.DB, table, column, decl string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + decl)
	return err
}

// ---- Settings ----

func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, time.Now().UTC())
	return err
}

func (s *Store) EnsurePepper() (string, error) {
	v, err := s.GetSetting("token_pepper")
	if err == nil && v != "" {
		return v, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	v, err = authNewPepper()
	if err != nil {
		return "", err
	}
	if err := s.SetSetting("token_pepper", v); err != nil {
		return "", err
	}
	return v, nil
}

// ---- Users ----

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash,omitempty"`
	Role         string    `json:"role"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (s *Store) CreateUser(u *User) error {
	now := time.Now().UTC()
	res, err := s.db.Exec(`INSERT INTO users(username,password_hash,role,status,created_at,updated_at)
		VALUES(?,?,?,?,?,?)`, u.Username, u.PasswordHash, u.Role, "active", now, now)
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UserByUsername(username string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT id,username,password_hash,role,status,created_at,updated_at FROM users WHERE username=?`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) UserByID(id int64) (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT id,username,password_hash,role,status,created_at,updated_at FROM users WHERE id=?`, id).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT id,username,password_hash,role,status,created_at,updated_at FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]User, 0)
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Status, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUserRole(id int64, role, status string) error {
	_, err := s.db.Exec(`UPDATE users SET role=?, status=?, updated_at=? WHERE id=?`, role, status, time.Now().UTC(), id)
	return err
}

func (s *Store) DeleteUser(id int64) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	return err
}

// ---- Tokens ----

type Token struct {
	ID          int64         `json:"id"`
	Name        string        `json:"name"`
	SecretHash  string        `json:"secret_hash,omitempty"`
	SecretEnc   string        `json:"-"`
	ClientID    sql.NullInt64 `json:"client_id"`
	OwnerUserID int64         `json:"owner_user_id"`
	ExpiresAt   sql.NullTime  `json:"expires_at"`
	Status      string        `json:"status"`
	CreatedAt   time.Time     `json:"created_at"`
}

func (s *Store) CreateToken(t *Token, grantUserIDs []int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	res, err := tx.Exec(`INSERT INTO tokens(name,secret_hash,client_id,owner_user_id,expires_at,status,created_at)
		VALUES(?,?,?,?,?,?,?)`, t.Name, t.SecretHash, t.ClientID, t.OwnerUserID, t.ExpiresAt, "active", now)
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	for _, uid := range grantUserIDs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO token_grants(token_id,user_id) VALUES(?,?)`, t.ID, uid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) TokenByHash(hash string) (*Token, error) {
	t := &Token{}
	err := s.db.QueryRow(`SELECT id,name,secret_hash,COALESCE(secret_enc,''),client_id,owner_user_id,expires_at,status,created_at FROM tokens WHERE secret_hash=?`, hash).
		Scan(&t.ID, &t.Name, &t.SecretHash, &t.SecretEnc, &t.ClientID, &t.OwnerUserID, &t.ExpiresAt, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (s *Store) TokenByID(id int64) (*Token, error) {
	t := &Token{}
	err := s.db.QueryRow(`SELECT id,name,secret_hash,COALESCE(secret_enc,''),client_id,owner_user_id,expires_at,status,created_at FROM tokens WHERE id=?`, id).
		Scan(&t.ID, &t.Name, &t.SecretHash, &t.SecretEnc, &t.ClientID, &t.OwnerUserID, &t.ExpiresAt, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// ErrHostTokenConflict is returned when an existing host_id is re-registered
// with a different token than the one already bound to it.
var ErrHostTokenConflict = errors.New("host id already bound to another token")

// RegisterAgentClient registers or refreshes a controlled end identified by
// its self-generated host_id and pairing token. The token hash is scoped by
// host_id, so different hosts may reuse the same token string. The first
// registration creates the client and token rows; later registrations must
// present the same token for that host_id.
func (s *Store) RegisterAgentClient(hostID, tokenHash, tokenEnc, name, osName, arch, version, ip string, ownerUserID int64) (*Client, *Token, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	c := &Client{}
	err = tx.QueryRow(`SELECT id,user_id,COALESCE(host_id,''),name,COALESCE(os,''),COALESCE(arch,''),COALESCE(version,''),token_id,status,last_seen,COALESCE(last_ip,''),created_at FROM clients WHERE host_id=?`, hostID).
		Scan(&c.ID, &c.UserID, &c.HostID, &c.Name, &c.OS, &c.Arch, &c.Version, &c.TokenID, &c.Status, &c.LastSeen, &c.LastIP, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		res, err := tx.Exec(`INSERT INTO clients(user_id,host_id,name,os,arch,version,status,last_seen,last_ip,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, ownerUserID, hostID, name, osName, arch, version, "online", now, ip, now)
		if err != nil {
			return nil, nil, err
		}
		id, _ := res.LastInsertId()
		c = &Client{ID: id, UserID: ownerUserID, HostID: hostID, Name: name, OS: osName, Arch: arch, Version: version,
			Status: "online", LastSeen: sql.NullTime{Time: now, Valid: true}, LastIP: ip, CreatedAt: now}
		t, err := createAgentTokenTx(tx, uint32(c.ID), tokenHash, tokenEnc, ownerUserID, now)
		if err != nil {
			return nil, nil, err
		}
		if _, err := tx.Exec(`UPDATE clients SET token_id=? WHERE id=?`, t.ID, c.ID); err != nil {
			return nil, nil, err
		}
		c.TokenID = sql.NullInt64{Int64: t.ID, Valid: true}
		if err := tx.Commit(); err != nil {
			return nil, nil, err
		}
		return c, t, nil
	}
	if err != nil {
		return nil, nil, err
	}

	var tok *Token
	if c.TokenID.Valid {
		tok, err = tokenByIDTx(tx, c.TokenID.Int64)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, err
		}
		if errors.Is(err, sql.ErrNoRows) {
			tok = nil
		}
	}
	if tok == nil {
		tok, err = tokenByClientTx(tx, c.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, err
		}
		if errors.Is(err, sql.ErrNoRows) {
			tok = nil
		}
	}
	if tok == nil {
		tok, err = createAgentTokenTx(tx, uint32(c.ID), tokenHash, tokenEnc, ownerUserID, now)
		if err != nil {
			return nil, nil, err
		}
	} else {
		if tok.SecretHash != tokenHash {
			return nil, nil, ErrHostTokenConflict
		}
		if tok.Status != "active" {
			return nil, nil, errors.New("token revoked")
		}
		if tok.ExpiresAt.Valid && tok.ExpiresAt.Time.Before(now) {
			return nil, nil, errors.New("token expired")
		}
	}
	if _, err := tx.Exec(`UPDATE clients SET name=?,os=?,arch=?,version=?,token_id=?,status='online',last_seen=?,last_ip=? WHERE id=?`,
		name, osName, arch, version, tok.ID, now, ip, c.ID); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	c.HostID = hostID
	c.Name, c.OS, c.Arch, c.Version = name, osName, arch, version
	c.TokenID = sql.NullInt64{Int64: tok.ID, Valid: true}
	c.Status = "online"
	c.LastSeen = sql.NullTime{Time: now, Valid: true}
	c.LastIP = ip
	return c, tok, nil
}

func createAgentTokenTx(tx *sql.Tx, clientID uint32, tokenHash, tokenEnc string, ownerUserID int64, now time.Time) (*Token, error) {
	t := &Token{
		Name:        "agent-token",
		SecretHash:  tokenHash,
		SecretEnc:   tokenEnc,
		ClientID:    sql.NullInt64{Int64: int64(clientID), Valid: true},
		OwnerUserID: ownerUserID,
		Status:      "active",
		CreatedAt:   now,
	}
	res, err := tx.Exec(`INSERT INTO tokens(name,secret_hash,secret_enc,client_id,owner_user_id,expires_at,status,created_at)
		VALUES(?,?,?,?,?,?,?,?)`, t.Name, t.SecretHash, t.SecretEnc, t.ClientID, t.OwnerUserID, t.ExpiresAt, "active", now)
	if err != nil {
		return nil, err
	}
	t.ID, _ = res.LastInsertId()
	if _, err := tx.Exec(`INSERT OR IGNORE INTO token_grants(token_id,user_id) VALUES(?,?)`, t.ID, ownerUserID); err != nil {
		return nil, err
	}
	return t, nil
}

func tokenByIDTx(tx *sql.Tx, id int64) (*Token, error) {
	t := &Token{}
	err := tx.QueryRow(`SELECT id,name,secret_hash,COALESCE(secret_enc,''),client_id,owner_user_id,expires_at,status,created_at FROM tokens WHERE id=?`, id).
		Scan(&t.ID, &t.Name, &t.SecretHash, &t.SecretEnc, &t.ClientID, &t.OwnerUserID, &t.ExpiresAt, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func tokenByClientTx(tx *sql.Tx, clientID int64) (*Token, error) {
	t := &Token{}
	err := tx.QueryRow(`SELECT id,name,secret_hash,COALESCE(secret_enc,''),client_id,owner_user_id,expires_at,status,created_at FROM tokens WHERE client_id=? ORDER BY id LIMIT 1`, clientID).
		Scan(&t.ID, &t.Name, &t.SecretHash, &t.SecretEnc, &t.ClientID, &t.OwnerUserID, &t.ExpiresAt, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// OwnerUserID returns the administrator that owns agent-created records.
func (s *Store) OwnerUserID() (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM users ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, id LIMIT 1`).Scan(&id)
	return id, err
}

// ValidToken checks that a token registered by an Agent is active and bound to
// the requested client. Any logged-in user holding the token is authorized;
// there is no admin pre-grant step.
func (s *Store) ValidToken(hash string, clientID uint32, userID int64) (*Token, error) {
	t, err := s.TokenByHash(hash)
	if err != nil {
		return nil, err
	}
	if t.Status != "active" {
		return nil, errors.New("token revoked")
	}
	if t.ExpiresAt.Valid && t.ExpiresAt.Time.Before(time.Now().UTC()) {
		return nil, errors.New("token expired")
	}
	if !t.ClientID.Valid || int64(clientID) != t.ClientID.Int64 {
		return nil, errors.New("token not bound to this client")
	}
	return t, nil
}

// ValidTokenForVisitor is retained for legacy callers; new pairing resolves
// the client by host_id first and then calls ValidToken.
func (s *Store) ValidTokenForVisitor(hash string, userID int64) (*Token, error) {
	t, err := s.TokenByHash(hash)
	if err != nil {
		return nil, err
	}
	if t.Status != "active" || (t.ExpiresAt.Valid && t.ExpiresAt.Time.Before(time.Now().UTC())) {
		return nil, errors.New("token inactive or expired")
	}
	if !t.ClientID.Valid {
		return nil, errors.New("token not bound to an online client")
	}
	return t, nil
}

func (s *Store) TokenAllowedForClient(hash string, clientID uint32) (*Token, error) {
	t, err := s.TokenByHash(hash)
	if err != nil {
		return nil, err
	}
	if t.Status != "active" || (t.ExpiresAt.Valid && t.ExpiresAt.Time.Before(time.Now().UTC())) {
		return nil, errors.New("token inactive or expired")
	}
	if t.ClientID.Valid && int64(clientID) != t.ClientID.Int64 {
		return nil, errors.New("token bound to another client")
	}
	return t, nil
}

func (s *Store) ListTokens() ([]Token, error) {
	rows, err := s.db.Query(`SELECT id,name,secret_hash,COALESCE(secret_enc,''),client_id,owner_user_id,expires_at,status,created_at FROM tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Token, 0)
	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Name, &t.SecretHash, &t.SecretEnc, &t.ClientID, &t.OwnerUserID, &t.ExpiresAt, &t.Status, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) RevokeToken(id int64) error {
	_, err := s.db.Exec(`UPDATE tokens SET status='revoked' WHERE id=?`, id)
	return err
}

func (s *Store) SetTokenGrants(tokenID int64, userIDs []int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM token_grants WHERE token_id=?`, tokenID); err != nil {
		return err
	}
	for _, uid := range userIDs {
		if _, err := tx.Exec(`INSERT INTO token_grants(token_id,user_id) VALUES(?,?)`, tokenID, uid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- Clients ----

type Client struct {
	ID        int64         `json:"id"`
	UserID    int64         `json:"user_id"`
	HostID    string        `json:"host_id"`
	Name      string        `json:"name"`
	OS        string        `json:"os"`
	Arch      string        `json:"arch"`
	Version   string        `json:"version"`
	TokenID   sql.NullInt64 `json:"token_id"`
	Status    string        `json:"status"`
	LastSeen  sql.NullTime  `json:"last_seen"`
	LastIP    string        `json:"last_ip"`
	CreatedAt time.Time     `json:"created_at"`
}

func (s *Store) UpsertClient(c *Client) error {
	now := time.Now().UTC()
	var existing int64
	err := s.db.QueryRow(`SELECT id FROM clients WHERE name=? AND user_id=?`, c.Name, c.UserID).Scan(&existing)
	if err == sql.ErrNoRows {
		res, err := s.db.Exec(`INSERT INTO clients(user_id,host_id,name,os,arch,version,token_id,status,last_seen,last_ip,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, c.UserID, nullIfEmpty(c.HostID), c.Name, c.OS, c.Arch, c.Version, c.TokenID, "online", now, c.LastIP, now)
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		return nil
	}
	if err != nil {
		return err
	}
	c.ID = existing
	_, err = s.db.Exec(`UPDATE clients SET host_id=?,os=?,arch=?,version=?,token_id=?,status='online',last_seen=?,last_ip=? WHERE id=?`,
		nullIfEmpty(c.HostID), c.OS, c.Arch, c.Version, c.TokenID, now, c.LastIP, c.ID)
	return err
}

func (s *Store) ClientByID(id int64) (*Client, error) {
	c := &Client{}
	err := s.db.QueryRow(`SELECT id,user_id,COALESCE(host_id,''),name,COALESCE(os,''),COALESCE(arch,''),COALESCE(version,''),token_id,status,last_seen,COALESCE(last_ip,''),created_at FROM clients WHERE id=?`, id).
		Scan(&c.ID, &c.UserID, &c.HostID, &c.Name, &c.OS, &c.Arch, &c.Version, &c.TokenID, &c.Status, &c.LastSeen, &c.LastIP, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) ClientByHostID(hostID string) (*Client, error) {
	c := &Client{}
	err := s.db.QueryRow(`SELECT id,user_id,COALESCE(host_id,''),name,COALESCE(os,''),COALESCE(arch,''),COALESCE(version,''),token_id,status,last_seen,COALESCE(last_ip,''),created_at FROM clients WHERE host_id=?`, hostID).
		Scan(&c.ID, &c.UserID, &c.HostID, &c.Name, &c.OS, &c.Arch, &c.Version, &c.TokenID, &c.Status, &c.LastSeen, &c.LastIP, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.db.Query(`SELECT id,user_id,COALESCE(host_id,''),name,COALESCE(os,''),COALESCE(arch,''),COALESCE(version,''),token_id,status,last_seen,COALESCE(last_ip,''),created_at FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Client, 0)
	for rows.Next() {
		var c Client
		if err := rows.Scan(&c.ID, &c.UserID, &c.HostID, &c.Name, &c.OS, &c.Arch, &c.Version, &c.TokenID, &c.Status, &c.LastSeen, &c.LastIP, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) SetClientStatus(id int64, online bool) error {
	status := "offline"
	if online {
		status = "online"
	}
	_, err := s.db.Exec(`UPDATE clients SET status=?, last_seen=? WHERE id=?`, status, time.Now().UTC(), id)
	return err
}

// DeleteClient removes a controlled-end client together with every row that
// references it (services, split routes and their token ACLs, visitor/stream
// sessions, and the agent token issued for that client). The schema uses
// foreign keys without ON DELETE CASCADE, so dependents must be removed first
// inside one transaction or SQLite rejects the delete with
// "FOREIGN KEY constraint failed".
func (s *Store) DeleteClient(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// token_route_acl references both client_routes and tokens.
	if _, err := tx.Exec(`DELETE FROM token_route_acl
		WHERE client_route_id IN (SELECT id FROM client_routes WHERE client_id=?)
		   OR token_id IN (SELECT id FROM tokens WHERE client_id=?)`, id, id); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM client_routes WHERE client_id=?`,
		`DELETE FROM services WHERE client_id=?`,
		`DELETE FROM visitor_sessions WHERE client_id=?`,
		`DELETE FROM sessions WHERE client_id=?`,
		`DELETE FROM clients WHERE id=?`,
		// tokens are deleted after clients: clients.token_id references tokens(id).
		`DELETE FROM token_grants WHERE token_id IN (SELECT id FROM tokens WHERE client_id=?)`,
		`DELETE FROM tokens WHERE client_id=?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- Services / Routes ----

type Service struct {
	ID            uint32        `json:"id"`
	ClientID      int64         `json:"client_id"`
	Name          string        `json:"name"`
	Protocol      string        `json:"protocol"`
	LocalIP       string        `json:"local_ip"`
	LocalPort     int           `json:"local_port"`
	PublicPort    sql.NullInt64 `json:"public_port"`
	Enabled       bool          `json:"enabled"`
	AllowedCIDRs  string        `json:"allowed_cidrs,omitempty"`
	MaxConn       sql.NullInt64 `json:"max_conn"`
	BandwidthKbps sql.NullInt64 `json:"bandwidth_kbps"`
}

type Route struct {
	ID         uint32         `json:"id"`
	ClientID   int64          `json:"client_id"`
	Name       string         `json:"name"`
	CIDR       string         `json:"cidr"`
	PortPolicy string         `json:"port_policy"`
	Ports      sql.NullString `json:"ports"`
	Enabled    bool           `json:"enabled"`
}

func (s *Store) ReplaceServices(clientID int64, svcs []Service) ([]Service, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM services WHERE client_id=?`, clientID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for i := range svcs {
		svcs[i].ClientID = clientID
		res, err := tx.Exec(`INSERT INTO services(client_id,name,protocol,local_ip,local_port,public_port,enabled,allowed_cidrs,max_conn,bandwidth_kbps,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, clientID, svcs[i].Name, svcs[i].Protocol, svcs[i].LocalIP, svcs[i].LocalPort,
			svcs[i].PublicPort, boolInt(svcs[i].Enabled), svcs[i].AllowedCIDRs, svcs[i].MaxConn, svcs[i].BandwidthKbps, now)
		if err != nil {
			return nil, fmt.Errorf("service %q: %w", svcs[i].Name, err)
		}
		id, _ := res.LastInsertId()
		svcs[i].ID = uint32(id)
	}
	return svcs, tx.Commit()
}

func (s *Store) ServiceByID(id uint32) (*Service, error) {
	svc := &Service{}
	err := s.db.QueryRow(`SELECT id,client_id,name,protocol,local_ip,local_port,public_port,enabled,allowed_cidrs,max_conn,bandwidth_kbps
		FROM services WHERE id=?`, id).
		Scan(&svc.ID, &svc.ClientID, &svc.Name, &svc.Protocol, &svc.LocalIP, &svc.LocalPort,
			&svc.PublicPort, &svc.Enabled, &svc.AllowedCIDRs, &svc.MaxConn, &svc.BandwidthKbps)
	if err != nil {
		return nil, err
	}
	return svc, nil
}

func (s *Store) ServiceByPublicPort(port int) (*Service, error) {
	svc := &Service{}
	err := s.db.QueryRow(`SELECT id,client_id,name,protocol,local_ip,local_port,public_port,enabled,allowed_cidrs,max_conn,bandwidth_kbps
		FROM services WHERE public_port=? AND enabled=1`, port).
		Scan(&svc.ID, &svc.ClientID, &svc.Name, &svc.Protocol, &svc.LocalIP, &svc.LocalPort,
			&svc.PublicPort, &svc.Enabled, &svc.AllowedCIDRs, &svc.MaxConn, &svc.BandwidthKbps)
	if err != nil {
		return nil, err
	}
	return svc, nil
}

func (s *Store) ListServicesByClient(clientID int64) ([]Service, error) {
	rows, err := s.db.Query(`SELECT id,client_id,name,protocol,local_ip,local_port,public_port,enabled,allowed_cidrs,max_conn,bandwidth_kbps
		FROM services WHERE client_id=? ORDER BY id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Service, 0)
	for rows.Next() {
		var svc Service
		if err := rows.Scan(&svc.ID, &svc.ClientID, &svc.Name, &svc.Protocol, &svc.LocalIP, &svc.LocalPort,
			&svc.PublicPort, &svc.Enabled, &svc.AllowedCIDRs, &svc.MaxConn, &svc.BandwidthKbps); err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	return out, rows.Err()
}

func (s *Store) ReplaceRoutes(clientID int64, routes []Route) ([]Route, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Route IDs are regenerated on every agent registration, but token ACLs
	// reference client_routes(id). Snapshot ACLs by route name and drop them
	// before deleting routes (otherwise SQLite fails on the foreign key), then
	// re-attach them to the re-created route rows with the same name.
	type routeACL struct {
		tokenID int64
		name    string
		policy  string
		ports   sql.NullString
	}
	var savedACLs []routeACL
	rows, err := tx.Query(`SELECT a.token_id, r.name, a.port_policy, a.ports
		FROM token_route_acl a JOIN client_routes r ON r.id = a.client_route_id
		WHERE r.client_id=?`, clientID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a routeACL
		if err := rows.Scan(&a.tokenID, &a.name, &a.policy, &a.ports); err != nil {
			_ = rows.Close()
			return nil, err
		}
		savedACLs = append(savedACLs, a)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM token_route_acl
		WHERE client_route_id IN (SELECT id FROM client_routes WHERE client_id=?)`, clientID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM client_routes WHERE client_id=?`, clientID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	newIDs := make(map[string]uint32, len(routes))
	for i := range routes {
		routes[i].ClientID = clientID
		res, err := tx.Exec(`INSERT INTO client_routes(client_id,name,cidr,port_policy,ports,enabled,created_at)
			VALUES(?,?,?,?,?,?,?)`, clientID, routes[i].Name, routes[i].CIDR, routes[i].PortPolicy,
			routes[i].Ports, boolInt(routes[i].Enabled), now)
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", routes[i].Name, err)
		}
		id, _ := res.LastInsertId()
		routes[i].ID = uint32(id)
		newIDs[routes[i].Name] = routes[i].ID
	}
	for _, a := range savedACLs {
		id, ok := newIDs[a.name]
		if !ok {
			continue // route no longer declared by the agent
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO token_route_acl(token_id,client_route_id,port_policy,ports)
			VALUES(?,?,?,?)`, a.tokenID, id, a.policy, a.ports); err != nil {
			return nil, err
		}
	}
	return routes, tx.Commit()
}

func (s *Store) RouteByID(id uint32) (*Route, error) {
	r := &Route{}
	err := s.db.QueryRow(`SELECT id,client_id,name,cidr,port_policy,ports,enabled FROM client_routes WHERE id=?`, id).
		Scan(&r.ID, &r.ClientID, &r.Name, &r.CIDR, &r.PortPolicy, &r.Ports, &r.Enabled)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Store) ListRoutesByClient(clientID int64) ([]Route, error) {
	rows, err := s.db.Query(`SELECT id,client_id,name,cidr,port_policy,ports,enabled FROM client_routes WHERE client_id=? ORDER BY id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Route, 0)
	for rows.Next() {
		var r Route
		if err := rows.Scan(&r.ID, &r.ClientID, &r.Name, &r.CIDR, &r.PortPolicy, &r.Ports, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type TokenRouteACL struct {
	TokenID       int64
	ClientRouteID uint32
	PortPolicy    string
	Ports         sql.NullString
}

func (s *Store) SetTokenRouteACL(tokenID int64, rules []TokenRouteACL) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM token_route_acl WHERE token_id=?`, tokenID); err != nil {
		return err
	}
	for _, r := range rules {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO token_route_acl(token_id,client_route_id,port_policy,ports)
			VALUES(?,?,?,?)`, tokenID, r.ClientRouteID, r.PortPolicy, r.Ports); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TokenRouteRules returns all explicit route ACL rules configured for a token.
// An empty slice means the token inherits all routes declared by its client.
func (s *Store) TokenRouteRules(tokenID int64) ([]TokenRouteACL, error) {
	rows, err := s.db.Query(`SELECT token_id,client_route_id,port_policy,ports FROM token_route_acl WHERE token_id=?`, tokenID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TokenRouteACL
	for rows.Next() {
		var r TokenRouteACL
		if err := rows.Scan(&r.TokenID, &r.ClientRouteID, &r.PortPolicy, &r.Ports); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) TokenRouteACL(tokenID int64, routeID uint32) (*TokenRouteACL, error) {
	r := &TokenRouteACL{}
	err := s.db.QueryRow(`SELECT token_id,client_route_id,port_policy,ports FROM token_route_acl WHERE token_id=? AND client_route_id=?`, tokenID, routeID).
		Scan(&r.TokenID, &r.ClientRouteID, &r.PortPolicy, &r.Ports)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ---- Audit / visitor sessions ----

type AuditEntry struct {
	TS               time.Time      `json:"ts"`
	UserID           sql.NullInt64  `json:"user_id"`
	ClientID         sql.NullInt64  `json:"client_id"`
	ServiceID        sql.NullInt64  `json:"service_id"`
	VisitorSessionID sql.NullString `json:"visitor_session_id"`
	RouteID          sql.NullInt64  `json:"route_id"`
	AccessMode       sql.NullString `json:"access_mode"`
	RequestID        sql.NullString `json:"request_id"`
	Action           string         `json:"action"`
	SrcIP            sql.NullString `json:"src_ip"`
	SrcPort          sql.NullInt64  `json:"src_port"`
	DstIP            sql.NullString `json:"dst_ip"`
	DstPort          sql.NullInt64  `json:"dst_port"`
	Protocol         sql.NullString `json:"protocol"`
	Result           string         `json:"result"`
	Reason           sql.NullString `json:"reason"`
	BytesIn          int64          `json:"bytes_in"`
	BytesOut         int64          `json:"bytes_out"`
	DurationMs       int64          `json:"duration_ms"`
}

func (s *Store) AddAudit(e AuditEntry) error {
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	_, err := s.db.Exec(`INSERT INTO audit_logs(ts,user_id,client_id,service_id,visitor_session_id,route_id,access_mode,
		request_id,action,src_ip,src_port,dst_ip,dst_port,protocol,result,reason,bytes_in,bytes_out,duration_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.TS, e.UserID, e.ClientID, e.ServiceID, e.VisitorSessionID, e.RouteID, e.AccessMode,
		e.RequestID, e.Action, e.SrcIP, e.SrcPort, e.DstIP, e.DstPort, e.Protocol,
		e.Result, e.Reason, e.BytesIn, e.BytesOut, e.DurationMs)
	return err
}

func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT ts,user_id,client_id,service_id,visitor_session_id,route_id,access_mode,
		request_id,action,src_ip,src_port,dst_ip,dst_port,protocol,result,reason,bytes_in,bytes_out,duration_ms
		FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuditEntry, 0)
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.TS, &e.UserID, &e.ClientID, &e.ServiceID, &e.VisitorSessionID, &e.RouteID, &e.AccessMode,
			&e.RequestID, &e.Action, &e.SrcIP, &e.SrcPort, &e.DstIP, &e.DstPort, &e.Protocol,
			&e.Result, &e.Reason, &e.BytesIn, &e.BytesOut, &e.DurationMs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullIfEmpty(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func authNewPepper() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
