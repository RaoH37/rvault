package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// schemaVersion is the version of the database layout written by this
// program. Version 1 is the original layout (meta + credentials), which has
// no "schema_version" key.
const schemaVersion = 2

const metaSchemaVersion = "schema_version"

// ErrNewerSchema is returned when the database was written by a newer
// version of the program.
var ErrNewerSchema = errors.New("database was created by a newer version of credentials")

// migrations[i] upgrades the schema from version i+1 to i+2. Each runs in
// the same transaction as the version bump. Existing tables are never
// altered: older versions of the program can still read the credentials.
var migrations = []string{
	// 1 -> 2: admin account and API keys. Security-relevant fields live in
	// the encrypted "sealed" column; clear-text columns only serve lookups
	// and uniqueness and are checked against the sealed copy on read.
	`CREATE TABLE IF NOT EXISTS admin (
		id         INTEGER PRIMARY KEY CHECK (id = 1),
		sealed     BLOB NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS api_keys (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		name         TEXT NOT NULL,
		fingerprint  TEXT NOT NULL,
		sealed       BLOB NOT NULL,
		created_at   INTEGER NOT NULL,
		last_used_at INTEGER,
		revoked_at   INTEGER
	);
	CREATE UNIQUE INDEX IF NOT EXISTS api_keys_active_fingerprint
		ON api_keys(fingerprint) WHERE revoked_at IS NULL;
	CREATE UNIQUE INDEX IF NOT EXISTS api_keys_active_name
		ON api_keys(name) WHERE revoked_at IS NULL;`,
}

// migrate brings the schema up to schemaVersion. It runs after the
// passphrase has been checked, so that a wrong passphrase never modifies
// the database.
func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	defer tx.Rollback()

	v, err := readSchemaVersion(ctx, tx)
	if err != nil {
		return err
	}
	if v > schemaVersion {
		return fmt.Errorf("%w (schema version %d, this program supports up to %d)", ErrNewerSchema, v, schemaVersion)
	}
	if v == schemaVersion {
		return nil
	}
	for ; v < schemaVersion; v++ {
		if _, err := tx.ExecContext(ctx, migrations[v-1]); err != nil {
			return fmt.Errorf("migrate schema %d -> %d: %w", v, v+1, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		metaSchemaVersion, []byte(strconv.Itoa(schemaVersion))); err != nil {
		return fmt.Errorf("migrate: write schema version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

func readSchemaVersion(ctx context.Context, tx *sql.Tx) (int, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaSchemaVersion).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 1, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	v, err := strconv.Atoi(string(raw))
	if err != nil || v < 1 {
		return 0, fmt.Errorf("corrupted database: invalid schema version %q", raw)
	}
	return v, nil
}
