package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// rekeyTestDB is a database of its own, since a rekey covers every row.
func rekeyTestDB(t *testing.T) *Store {
	t.Helper()
	admin := testDB(t)
	name := "artex_rekey_" + strings.ToLower(rand.Text())
	s, err := Open(context.Background(), withDatabase(t, os.Getenv("ARTEX_TEST_PG"), name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		_, _ = admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
	})
	return s
}

func insertStored(t *testing.T, s *Store, taskID int64, username, stored string) {
	t.Helper()
	if _, err := s.ExecContext(context.Background(),
		`INSERT INTO task_credentials (task_id, domain, username, password) VALUES ($1, 'rekey.example.com', $2, $3)`, taskID, username, stored); err != nil {
		t.Fatal(err)
	}
}

func storedPasswords(t *testing.T, s *Store) map[string]string {
	t.Helper()
	rows, err := s.QueryContext(context.Background(), `SELECT task_id || '/' || username, password FROM task_credentials`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func rekey(t *testing.T, s *Store, dryRun bool) RekeyResult {
	t.Helper()
	copied, err := s.CopiedSecrets(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.RekeyCredentials(context.Background(), copied, dryRun)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRekeyCredentialsDB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := rekeyTestDB(t)
	oldKey, newKey, lostKey := testKey(1), testKey(2), testKey(3)
	taskID, _ := testEngagement(t, s, "rekey")
	seal := func(key []byte, username, password string) string {
		stored, err := CredentialKeys{Current: key}.Seal(password, passwordPlace(taskID, "rekey.example.com", username))
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	readable := map[string]string{
		"current": "Curr3nt!", "previous": "Prev1ous!", "old-previous": "0ld-prev!", "old-current": "0ld-curr!",
		"plain": "Pl4in!", "enc-plain": "enc:Pl4in!", "escaped": "enc:v2:Esc4ped!", "none": "",
	}
	insertStored(t, s, taskID, "current", seal(newKey, "current", "Curr3nt!"))
	insertStored(t, s, taskID, "previous", seal(oldKey, "previous", "Prev1ous!"))
	insertStored(t, s, taskID, "old-previous", sealOldFormat(t, oldKey, "0ld-prev!"))
	insertStored(t, s, taskID, "old-current", sealOldFormat(t, newKey, "0ld-curr!"))
	insertStored(t, s, taskID, "plain", "Pl4in!")
	insertStored(t, s, taskID, "enc-plain", "enc:Pl4in!")
	insertStored(t, s, taskID, "escaped", "enc:plain:enc:v2:Esc4ped!")
	insertStored(t, s, taskID, "none", "")
	bad := map[string]string{
		"lost":       seal(lostKey, "lost", "L0st-secret"),
		"old-lost":   sealOldFormat(t, lostKey, "L0st-secret"),
		"moved":      seal(oldKey, "elsewhere", "M0ved-secret"),
		"lookalike":  "enc:" + strings.Repeat("ab", 40),
		"damaged":    seal(oldKey, "damaged", "D4maged-secret")[:60],
		"old-copy-a": sealOldFormat(t, oldKey, "C0pied-secret"),
	}
	bad["old-copy-b"] = bad["old-copy-a"]
	for username, stored := range bad {
		insertStored(t, s, taskID, username, stored)
	}
	before := storedPasswords(t, s)
	s.SetCredentialKeys(CredentialKeys{Current: newKey, Previous: oldKey})

	want := RekeyResult{Current: 1, PreviousKey: 2, OldFormat: 1, Plaintext: 3}
	check := func(label string, got, want RekeyResult) {
		t.Helper()
		if len(got.Problems) != len(bad) {
			t.Errorf("%s: problems = %q, want %d", label, got.Problems, len(bad))
		}
		for _, p := range got.Problems {
			for _, secret := range []string{"-secret", "enc:", "abab"} {
				if strings.Contains(p, secret) {
					t.Errorf("%s: problem shows a value: %s", label, p)
				}
			}
		}
		got.Problems = nil
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", label, got, want)
		}
	}
	check("dry run", rekey(t, s, true), want)
	if after := storedPasswords(t, s); !reflect.DeepEqual(after, before) {
		t.Fatalf("the dry run changed rows:\n%v\n%v", before, after)
	}
	check("rekey", rekey(t, s, false), want)
	check("again", rekey(t, s, false), RekeyResult{Current: 7})

	after := storedPasswords(t, s)
	for username, stored := range bad {
		if got := after[fmt.Sprintf("%d/%s", taskID, username)]; got != stored {
			t.Errorf("%s was changed to %q", username, got)
		}
	}
	s.SetCredentialKeys(CredentialKeys{Current: newKey})
	got := credentialsByUser(t, s, taskID)
	for username, password := range readable {
		if c := got[username]; c.Password != password || c.PasswordError != "" {
			t.Errorf("%s = %+v with the new key alone, want %q", username, c, password)
		}
		if stored := after[fmt.Sprintf("%d/%s", taskID, username)]; password != "" && !strings.HasPrefix(stored, "enc:v2:"+CredentialKeyID(newKey)+":") {
			t.Errorf("%s stored as %q", username, stored)
		}
	}
	var touched int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM task_credentials WHERE updated_at <> created_at`).Scan(&touched); err != nil || touched != 0 {
		t.Errorf("rekey moved updated_at of %d rows, %v", touched, err)
	}
}

func TestCopiedSecretsDB(t *testing.T) {
	t.Parallel()
	s := rekeyTestDB(t)
	a, _ := testEngagement(t, s, "a")
	b, _ := testEngagement(t, s, "b")
	imported, rowCopy, keyCopy, alone := sealOldFormat(t, testKey(1), "i"), sealOldFormat(t, testKey(1), "r"), sealOldFormat(t, testKey(1), "k"), sealOldFormat(t, testKey(1), "a")
	insertStored(t, s, a, "imported", imported)
	insertStored(t, s, b, "imported", imported)
	insertStored(t, s, a, "victim", rowCopy)
	insertStored(t, s, b, "attacker", rowCopy)
	insertStored(t, s, a, "from-api-key", keyCopy)
	insertStored(t, s, a, "alone", alone)
	insertStored(t, s, a, "same-1", "enc:Reused!")
	insertStored(t, s, a, "same-2", "enc:Reused!")
	twice := sealOldFormat(t, testKey(1), "t")
	got, err := s.CopiedSecrets(context.Background(), []string{keyCopy, twice, twice, "sk-ant-plain", "sk-ant-plain"})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{rowCopy: true, keyCopy: true, twice: true}; !reflect.DeepEqual(got, want) {
		t.Errorf("copied = %v, want %v", got, want)
	}
}

func TestRekeyFoldsDomainsFirstDB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := rekeyTestDB(t)
	taskID, _ := testEngagement(t, s, "fold")
	if _, err := s.ExecContext(ctx, `INSERT INTO task_credentials (task_id, domain, username, password) VALUES ($1, 'BÜCHER.example.com', 'admin', 'F0lded!')`, taskID); err != nil {
		t.Fatal(err)
	}
	s.SetCredentialKeys(CredentialKeys{Current: testKey(1)})
	rekey(t, s, false)
	if err := s.BackfillCredentialDomains(ctx); err != nil {
		t.Fatal(err)
	}
	if c := credentialsByUser(t, s, taskID)["admin"]; c.Password != "F0lded!" || c.Domain != "bücher.example.com" {
		t.Errorf("credential = %+v", c)
	}
}

func TestRekeyKeepsAPasswordSavedMeanwhileDB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := rekeyTestDB(t)
	taskID, _ := testEngagement(t, s, "concurrent")
	insertStored(t, s, taskID, "admin", sealOldFormat(t, testKey(1), "0ld-pass!"))
	s.SetCredentialKeys(CredentialKeys{Current: testKey(2), Previous: testKey(1)})
	if err := s.BackfillCredentialDomains(ctx); err != nil {
		t.Fatal(err)
	}
	saved, err := s.sealPassword("N3w-pass!", taskID, "rekey.example.com", "admin")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `UPDATE task_credentials SET password = $1 WHERE task_id = $2`, saved, taskID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.RekeyCredentials(ctx, nil, false)
		done <- err
	}()
	for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
		if err := s.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c := credentialsByUser(t, s, taskID)["admin"]; c.Password != "N3w-pass!" {
		t.Errorf("credential = %+v, want the password saved during the rekey", c)
	}
}

func TestLockRekeyDB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := rekeyTestDB(t)
	release, err := s.LockRekey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LockRekey(ctx); !errors.Is(err, ErrRekeyRunning) {
		t.Errorf("second rekey: %v, want ErrRekeyRunning", err)
	}
	release()
	release, err = s.LockRekey(ctx)
	if err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
	release()
}
