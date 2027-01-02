package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// ErrSchemaMismatch is returned by OpenExisting when the database was not
// migrated by a binary of this version.
var ErrSchemaMismatch = errors.New("database schema is behind or ahead of this binary; run artex-cc serve or init to migrate")

// ExistingConnectTimeout bounds the connection attempt of OpenExisting
// when the DSN sets no connect_timeout.
const ExistingConnectTimeout = 3 * time.Second

// OpenExisting connects to a database that serve or init has already
// migrated, for short-lived commands. Unlike Open it never creates the
// database, takes the migration lock or migrates, and it uses ctx
// throughout. It returns ErrSchemaMismatch unless the base schema and the
// latest migration match this binary's.
func OpenExisting(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := connConfig(dsn, ExistingConnectTimeout)
	if err != nil {
		return nil, err
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(2)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	if err := checkSchema(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{DB: db}, nil
}

func checkSchema(ctx context.Context, db *sql.DB) error {
	migrations, err := loadMigrations(migrationsFS())
	if err != nil {
		return err
	}
	want := 0
	for _, m := range migrations {
		want = max(want, m.version)
	}
	sum := sha256.Sum256([]byte(schemaSQL))
	var checksum sql.NullString
	var version int
	err = db.QueryRowContext(ctx, `SELECT (SELECT checksum FROM schema_state LIMIT 1),
		(SELECT COALESCE(MAX(version), 0) FROM schema_migrations)`).Scan(&checksum, &version)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
		return ErrSchemaMismatch
	}
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if checksum.String != hex.EncodeToString(sum[:]) || version != want {
		return ErrSchemaMismatch
	}
	return nil
}
