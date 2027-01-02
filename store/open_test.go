package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// silentPostgres returns a DSN for a server that accepts and never answers.
func silentPostgres(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	return "postgres://qa:secret@" + ln.Addr().String() + "/qa"
}

func openWithin(t *testing.T, ctx context.Context, dsn string, limit time.Duration) (time.Duration, error) {
	t.Helper()
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		s, err := Open(ctx, dsn)
		if err == nil {
			s.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("connected")
		}
		return time.Since(start), err
	case <-time.After(limit):
		t.Fatalf("still connecting after %s", limit)
		return 0, nil
	}
}

func TestOpenGivesUpOnSilentServer(t *testing.T) {
	t.Parallel()
	dsn := silentPostgres(t)
	d, err := openWithin(t, context.Background(), dsn, startConnectTimeout+5*time.Second)
	if d < startConnectTimeout {
		t.Errorf("gave up after %s, want %s", d, startConnectTimeout)
	}
	if !strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "secret") {
		t.Errorf("error = %v, want the host and no password", err)
	}
}

func TestOpenKeepsConnectTimeoutOfDSN(t *testing.T) {
	t.Parallel()
	d, _ := openWithin(t, context.Background(), silentPostgres(t)+"?connect_timeout=1", 5*time.Second)
	if d > 3*time.Second {
		t.Errorf("gave up after %s, want 1s", d)
	}
}

func TestOpenEndsWithContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	openWithin(t, ctx, silentPostgres(t), 3*time.Second) //nolint:errcheck // only the time matters
}

func TestOpenWaitingForAnotherUpdateEndsWithContext(t *testing.T) {
	s := testDB(t)
	conn, err := s.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	openWithin(t, ctx, os.Getenv("ARTEX_TEST_PG"), 5*time.Second) //nolint:errcheck // only the time matters
}

func newDatabaseName() string { return fmt.Sprintf("artex_open_%d", time.Now().UnixNano()) }

func dropDatabase(t *testing.T, s *Store, name string) {
	t.Cleanup(func() { _, _ = s.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`) })
}

// The first host is down, and the one that answers keeps the role out of the
// postgres database.
func TestOpenOnSecondHostWithoutAccessToPostgres(t *testing.T) {
	s := testDB(t)
	ctx := context.Background()
	name := newDatabaseName()
	for _, q := range []string{
		`CREATE ROLE ` + name + ` LOGIN PASSWORD 'pw'`,
		`CREATE DATABASE ` + name + ` OWNER ` + name,
		`REVOKE CONNECT ON DATABASE postgres FROM PUBLIC`,
	} {
		if _, err := s.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`GRANT CONNECT ON DATABASE postgres TO PUBLIC`,
			`DROP DATABASE ` + name + ` WITH (FORCE)`,
			`DROP ROLE ` + name,
		} {
			if _, err := s.ExecContext(ctx, q); err != nil {
				t.Error(err)
			}
		}
	})
	live, err := url.Parse(os.Getenv("ARTEX_TEST_PG"))
	if err != nil {
		t.Fatal(err)
	}
	silent, err := url.Parse(silentPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(ctx, "postgres://"+name+":pw@"+silent.Host+","+live.Host+"/"+name+"?sslmode=disable&connect_timeout=2")
	if err != nil {
		t.Fatal(err)
	}
	got.Close()
}

// stuckPooler passes connections on to the test database, but answers nothing
// for the postgres database, or only its login.
func stuckPooler(t *testing.T, name string, login bool) string {
	t.Helper()
	u, err := url.Parse(os.Getenv("ARTEX_TEST_PG"))
	if err != nil {
		t.Fatal(err)
	}
	target := u.Host
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		size := make([]byte, 4)
		if _, err := io.ReadFull(c, size); err != nil {
			return
		}
		startup := make([]byte, binary.BigEndian.Uint32(size)-4)
		if _, err := io.ReadFull(c, startup); err != nil {
			return
		}
		if bytes.Contains(startup, []byte("database\x00postgres\x00")) {
			if login {
				_, _ = c.Write([]byte("R\x00\x00\x00\x08\x00\x00\x00\x00Z\x00\x00\x00\x05I"))
			}
			_, _ = io.Copy(io.Discard, c)
			return
		}
		pg, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer pg.Close()
		_, _ = pg.Write(append(size, startup...))
		go func() { _, _ = io.Copy(pg, c) }()
		_, _ = io.Copy(c, pg)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	u.Host = ln.Addr().String()
	u.Path = "/" + name
	return u.String()
}

func TestOpenThroughPoolerStuckOnPostgres(t *testing.T) {
	s := testDB(t)
	name := newDatabaseName()
	if _, err := s.ExecContext(context.Background(), `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	dropDatabase(t, s, name)
	for _, login := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		got, err := Open(ctx, stuckPooler(t, name, login))
		cancel()
		if err != nil {
			t.Fatalf("login %v: %v", login, err)
		}
		got.Close()
	}
}

func TestOpenMissingDatabaseThroughStuckPooler(t *testing.T) {
	testDB(t)
	t.Parallel()
	_, err := openWithin(t, context.Background(), stuckPooler(t, newDatabaseName(), true), ensureDatabaseTimeout+5*time.Second)
	if !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("error = %v, want that the database does not exist", err)
	}
}

func TestOpenCreatesDatabaseOnce(t *testing.T) {
	s := testDB(t)
	name := newDatabaseName()
	dropDatabase(t, s, name)
	errs := make(chan error)
	for range 4 {
		go func() {
			got, err := Open(context.Background(), withDatabase(t, os.Getenv("ARTEX_TEST_PG"), name))
			if err == nil {
				got.Close()
			}
			errs <- err
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}
