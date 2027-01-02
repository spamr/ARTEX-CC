package api

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/atomicfile"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestClaudeAccountsCreateListRemove(t *testing.T) {
	s := NewClaudeAccounts(t.TempDir(), store.CredentialKeys{})
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty list = %v, %v", list, err)
	}
	a, err := s.Create("  Work Max  ", ClaudeAccountLogin)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "work-max" || a.Label != "Work Max" || a.Kind != ClaudeAccountLogin || a.CreatedAt == "" {
		t.Fatalf("created %+v", a)
	}
	if m := fileMode(t, s.Dir(a.ID)); m != 0o700 {
		t.Errorf("account dir mode = %v, want 0700", m)
	}
	if m := fileMode(t, filepath.Join(s.Dir(a.ID), claudeAccountMetaFile)); m != 0o600 {
		t.Errorf("metadata mode = %v, want 0600", m)
	}
	if m := fileMode(t, filepath.Join(s.Dir(a.ID), claudeAccountProfiles)); m != 0o700 {
		t.Errorf("profiles dir mode = %v, want 0700", m)
	}
	b, err := s.Create("work max", ClaudeAccountLogin)
	if err != nil || b.ID != "work-max-2" {
		t.Fatalf("second account = %+v, %v", b, err)
	}
	if c, err := s.Create("Host", ClaudeAccountLogin); err != nil || c.ID != "account" {
		t.Fatalf("account labeled Host = %+v, %v", c, err)
	}
	list, err := s.List()
	if err != nil || len(list) != 3 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	for _, bad := range []string{"", "  ", "a\x00b", strings.Repeat("x", 101)} {
		if _, err := s.Create(bad, ClaudeAccountLogin); err == nil {
			t.Errorf("label %q accepted", bad)
		}
	}
	if _, err := s.Create("x", "token"); err == nil {
		t.Error("unknown kind accepted")
	}
	for _, id := range []string{"host", "../work-max", "Work-Max", "nope"} {
		if _, err := s.Get(id); !errors.Is(err, ErrClaudeAccountNotFound) {
			t.Errorf("Get(%q) = %v, want not found", id, err)
		}
	}
	if err := s.Remove(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Dir(a.ID)); !os.IsNotExist(err) {
		t.Errorf("account dir left behind: %v", err)
	}
	if err := s.Remove(a.ID); !errors.Is(err, ErrClaudeAccountNotFound) {
		t.Errorf("second remove = %v", err)
	}
}

func testCredentialKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func TestClaudeAccountsAPIKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{{"encrypted", testCredentialKey()}, {"plaintext", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := NewClaudeAccounts(dir, store.CredentialKeys{Current: tc.key})
			a, err := s.Create("console", ClaudeAccountAPIKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetAPIKey(a.ID, " sk-ant-api03-secret \n"); err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(s.Dir(a.ID), claudeAccountKeyFile)
			if m := fileMode(t, keyPath); m != 0o600 {
				t.Errorf("key file mode = %v, want 0600", m)
			}
			raw, _ := os.ReadFile(keyPath)
			if encrypted := tc.key != nil; encrypted == strings.Contains(string(raw), "sk-ant-api03-secret") {
				t.Errorf("stored key %q with encryption %v", raw, encrypted)
			}
			meta, _ := os.ReadFile(filepath.Join(s.Dir(a.ID), claudeAccountMetaFile))
			if strings.Contains(string(meta), "secret") {
				t.Errorf("metadata holds the key: %s", meta)
			}
			got, _ := s.Get(a.ID)
			if got.KeyEncrypted != (tc.key != nil) {
				t.Errorf("KeyEncrypted = %v", got.KeyEncrypted)
			}
			env, err := s.Environ(nil, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(env, "ANTHROPIC_API_KEY=sk-ant-api03-secret") {
				t.Errorf("env = %v", env)
			}
			if tc.key != nil {
				if _, err := NewClaudeAccounts(dir, store.CredentialKeys{}).Environ(nil, a.ID); err == nil {
					t.Error("an encrypted key opened without ARTEX_CREDENTIAL_KEY")
				}
				b, err := s.Create("other", ClaudeAccountAPIKey)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(s.Dir(b.ID), claudeAccountKeyFile), raw, 0o600); err != nil {
					t.Fatal(err)
				}
				if env, err := s.Environ(nil, b.ID); err == nil {
					t.Errorf("a key file copied to another account opened: %v", env)
				}
				const writtenBy0142 = "enc:1be7cb318aa64ac0ae0d2d496e81f04232a1600b6f19bbd27352e86534679f9c4d4ace0c523506c472790f96c898"
				if err := os.WriteFile(filepath.Join(s.Dir(b.ID), claudeAccountKeyFile), []byte(writtenBy0142), 0o600); err != nil {
					t.Fatal(err)
				}
				if env, err := s.Environ(nil, b.ID); err != nil || !slices.Contains(env, "ANTHROPIC_API_KEY=sk-ant-api03-v0142") {
					t.Errorf("env with a key 0.14.2 encrypted = %v, %v", env, err)
				}
				rotated := store.CredentialKeys{Current: make([]byte, 32), Previous: tc.key}
				env, err := NewClaudeAccounts(dir, rotated).Environ(nil, a.ID)
				if err != nil || !slices.Contains(env, "ANTHROPIC_API_KEY=sk-ant-api03-secret") {
					t.Errorf("env with the previous key = %v, %v", env, err)
				}
			}
		})
	}
	s := NewClaudeAccounts(t.TempDir(), store.CredentialKeys{})
	login, _ := s.Create("login", ClaudeAccountLogin)
	if err := s.SetAPIKey(login.ID, "sk-ant-x"); err == nil {
		t.Error("stored a key on a login account")
	}
	keyed, _ := s.Create("keyed", ClaudeAccountAPIKey)
	if _, err := s.Environ(nil, keyed.ID); err == nil {
		t.Error("an api_key account without a key gave an environment")
	}
	for _, bad := range []string{"", "sk ant", strings.Repeat("k", 513)} {
		if err := s.SetAPIKey(keyed.ID, bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
}

func TestClaudeAccountsEnviron(t *testing.T) {
	s := NewClaudeAccounts(t.TempDir(), store.CredentialKeys{})
	a, err := s.Create("work", ClaudeAccountLogin)
	if err != nil {
		t.Fatal(err)
	}
	base := []string{
		"PATH=/usr/bin",
		"HOME=/home/op",
		"HTTPS_PROXY=http://127.0.0.1:8788",
		"ANTHROPIC_API_KEY=host-key",
		"ANTHROPIC_AUTH_TOKEN=host-token",
		"CLAUDE_CODE_OAUTH_TOKEN=host-oauth",
		"CLAUDE_CONFIG_DIR=/home/op/.claude",
		"CLAUDE_CODE_USE_BEDROCK=1",
		"CLAUDE_CODE_USE_VERTEX=1",
		"ANTHROPIC_PROFILE=work",
		"ANTHROPIC_CONFIG_DIR=/home/op/.config/anthropic",
		"ANTHROPIC_BASE_URL=https://gateway.example",
		"ANTHROPIC_MODEL=opus",
	}
	env, err := s.Environ(base, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"PATH=/usr/bin",
		"HOME=/home/op",
		"HTTPS_PROXY=http://127.0.0.1:8788",
		"ANTHROPIC_MODEL=opus",
		"CLAUDE_CONFIG_DIR=" + s.Dir(a.ID),
		"ANTHROPIC_CONFIG_DIR=" + filepath.Join(s.Dir(a.ID), claudeAccountProfiles),
	}
	if !slices.Equal(env, want) {
		t.Errorf("env =\n%v\nwant\n%v", env, want)
	}
	if !filepath.IsAbs(s.Dir(a.ID)) {
		t.Errorf("account dir %q is relative; claude runs in the conversation workspace", s.Dir(a.ID))
	}
	got := WithoutProxyEnv([]string{"PATH=/usr/bin", "https_proxy=x", "HTTP_PROXY=x", "ALL_PROXY=x", "no_proxy=x"})
	if !slices.Equal(got, []string{"PATH=/usr/bin"}) {
		t.Errorf("WithoutProxyEnv = %v", got)
	}
	if _, err := s.Environ(base, "gone"); !errors.Is(err, ErrClaudeAccountNotFound) {
		t.Errorf("missing account = %v", err)
	}
}

func TestClaudeAccountsCheckStatus(t *testing.T) {
	out := filepath.Join(t.TempDir(), "env")
	bin := writeFakeClaude(t, `env > '`+out+`'
echo '{"loggedIn":true,"authMethod":"claude.ai","email":"op@example.com","orgName":"Org","subscriptionType":"max","configDirectory":"x"}'
`)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8788")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "host-oauth")
	s := NewClaudeAccounts(t.TempDir(), store.CredentialKeys{})
	a, _ := s.Create("work", ClaudeAccountLogin)
	got, err := s.CheckStatus(context.Background(), bin, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LoggedIn || got.AuthMethod != "claude.ai" || got.Email != "op@example.com" || got.OrgName != "Org" || got.SubscriptionType != "max" || got.CheckedAt == "" || got.StatusError != "" {
		t.Errorf("status = %+v", got)
	}
	if stored, _ := s.Get(a.ID); stored.Email != "op@example.com" {
		t.Errorf("stored = %+v", stored)
	}
	env, _ := os.ReadFile(out)
	if !strings.Contains(string(env), "CLAUDE_CONFIG_DIR="+s.Dir(a.ID)+"\n") {
		t.Errorf("status ran without the account dir:\n%s", env)
	}
	if strings.Contains(string(env), "HTTPS_PROXY") || strings.Contains(string(env), "host-oauth") {
		t.Errorf("status got the proxy or host credentials:\n%s", env)
	}

	failing := writeFakeClaude(t, "echo not json; exit 1\n")
	got, err = s.CheckStatus(context.Background(), failing, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LoggedIn || got.StatusError == "" {
		t.Errorf("failed status = %+v", got)
	}
}

func TestRunnerUsesConversationAccount(t *testing.T) {
	dataDir := t.TempDir()
	base, err := WriteMCPConfig(dataDir, "localhost:9400", "tok")
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	bin := writeFakeClaude(t, `env > '`+out+`'/"$(basename "$PWD")"
`)
	t.Setenv("ANTHROPIC_API_KEY", "host-key")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "host-oauth")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	os.Unsetenv("CLAUDE_CONFIG_DIR")

	accounts := NewClaudeAccounts(dataDir, store.CredentialKeys{Current: testCredentialKey()})
	acct, err := accounts.Create("console", ClaudeAccountAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.SetAPIKey(acct.ID, "sk-ant-account"); err != nil {
		t.Fatal(err)
	}
	store := newTestChatStore(t)
	r := NewRunner(bin, base, dataDir, 4)
	r.SetClaudeAccounts(accounts)
	bindTestRunner(t, r, store, NewHub())

	run := func(account string) string {
		t.Helper()
		c, err := store.Create(CreateConversationRequest{AccountID: account})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Start(context.Background(), c.ID, "", "", ""); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return !r.Running(c.ID) })
		env, err := os.ReadFile(filepath.Join(out, c.ID))
		if err != nil {
			t.Fatal(err)
		}
		return string(env)
	}
	env := run(acct.ID)
	for _, want := range []string{"ANTHROPIC_API_KEY=sk-ant-account\n", "CLAUDE_CONFIG_DIR=" + accounts.Dir(acct.ID) + "\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("account env lacks %q:\n%s", want, env)
		}
	}
	if strings.Contains(env, "host-key") || strings.Contains(env, "host-oauth") {
		t.Errorf("account env kept the host credentials:\n%s", env)
	}

	env = run("")
	if !strings.Contains(env, "ANTHROPIC_API_KEY=host-key\n") || !strings.Contains(env, "CLAUDE_CODE_OAUTH_TOKEN=host-oauth\n") {
		t.Errorf("host env lost the server's credentials:\n%s", env)
	}
	if strings.Contains(env, "CLAUDE_CONFIG_DIR=") {
		t.Errorf("host env got a config dir:\n%s", env)
	}

	gone, err := store.Create(CreateConversationRequest{AccountID: "gone"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background(), gone.ID, "", "", ""); !errors.Is(err, ErrClaudeAccountNotFound) {
		t.Errorf("start on a missing account = %v", err)
	}
	if r.Running(gone.ID) {
		t.Error("conversation runs without its account")
	}
}

func TestRekeyAPIKeys(t *testing.T) {
	dir := t.TempDir()
	oldKeys := store.CredentialKeys{Current: testCredentialKey()}
	rotated := store.CredentialKeys{Current: []byte(strings.Repeat("n", 32)), Previous: oldKeys.Current}
	add := func(keys store.CredentialKeys, label string) string {
		t.Helper()
		s := NewClaudeAccounts(dir, keys)
		a, err := s.Create(label, ClaudeAccountAPIKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetAPIKey(a.ID, "sk-ant-"+label); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(s.Dir(a.ID), claudeAccountKeyFile)
	}
	previous := add(oldKeys, "previous")
	add(store.CredentialKeys{}, "plain")
	add(rotated, "current")
	bad := map[string]string{}
	for _, label := range []string{"lost", "copied", "empty", "damaged-meta"} {
		bad[label] = add(store.CredentialKeys{Current: make([]byte, 32)}, label)
	}
	const writtenBy0142 = "enc:1be7cb318aa64ac0ae0d2d496e81f04232a1600b6f19bbd27352e86534679f9c4d4ace0c523506c472790f96c898"
	for path, content := range map[string]string{bad["copied"]: writtenBy0142, bad["empty"]: "\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(bad["damaged-meta"]), claudeAccountMetaFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewClaudeAccounts(dir, rotated)
	if _, err := s.Create("login", ClaudeAccountLogin); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(previous, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(previous+atomicfile.TempSuffix+"1", []byte("left by an interrupted rekey"), 0o600); err != nil {
		t.Fatal(err)
	}
	contents := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		paths, _ := filepath.Glob(filepath.Join(dir, ClaudeAccountsDir, "*", claudeAccountKeyFile))
		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out[p] = string(data)
		}
		return out
	}

	before := contents()
	copied := map[string]bool{writtenBy0142: true}
	want := store.RekeyResult{Current: 1, PreviousKey: 1, Plaintext: 1}
	check := func(label string, dryRun bool, want store.RekeyResult) {
		t.Helper()
		got, err := s.RekeyAPIKeys(copied, dryRun)
		if err != nil || len(got.Problems) != len(bad) {
			t.Errorf("%s: %+v, %v, want %d problems", label, got, err, len(bad))
		}
		got.Problems = nil
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", label, got, want)
		}
	}
	check("dry run", true, want)
	if !maps.Equal(contents(), before) {
		t.Error("the dry run changed a file")
	}
	check("rekey", false, want)
	check("again", false, store.RekeyResult{Current: 3})
	after := contents()
	for label, path := range bad {
		if after[path] != before[path] {
			t.Errorf("%s was changed", label)
		}
	}
	if m := fileMode(t, previous); m != 0o640 {
		t.Errorf("mode = %v, want the 0640 it had", m)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ClaudeAccountsDir, "*", "*"+atomicfile.TempSuffix+"*")); len(left) > 0 {
		t.Errorf("temporary files left: %v", left)
	}
	newOnly := NewClaudeAccounts(dir, store.CredentialKeys{Current: rotated.Current})
	for _, id := range []string{"previous", "plain", "current"} {
		env, err := newOnly.Environ(nil, id)
		if err != nil || !slices.Contains(env, "ANTHROPIC_API_KEY=sk-ant-"+id) {
			t.Errorf("%s with the new key alone: %v, %v", id, env, err)
		}
		if a, err := newOnly.Get(id); err != nil || !a.KeyEncrypted {
			t.Errorf("%s: %+v, %v, want the key shown as encrypted", id, a, err)
		}
	}
}

func TestReplaceFileKeepsAFileWrittenMeanwhile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := writeFileAtomic(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	old, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(path, []byte("rekeyed old"), old); err == nil {
		t.Error("replaced a file written meanwhile")
	}
	if data, _ := os.ReadFile(path); string(data) != "newer" {
		t.Errorf("content = %q", data)
	}
}

func TestRekeyRefusesASymlinkedKeyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need a privilege on Windows")
	}
	dir := t.TempDir()
	s := NewClaudeAccounts(dir, store.CredentialKeys{Current: testCredentialKey()})
	a, err := s.Create("linked", ClaudeAccountAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "someone-elses-file")
	if err := os.WriteFile(target, []byte("not an API key"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir(a.ID), claudeAccountKeyFile)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	res, err := s.RekeyAPIKeys(nil, false)
	if err != nil || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "not a regular file") || res.Plaintext != 0 {
		t.Errorf("rekey = %+v, %v, want the link refused", res, err)
	}
	if got, err := os.Readlink(path); err != nil || got != target {
		t.Errorf("the link was replaced: %q, %v", got, err)
	}
	if data, _ := os.ReadFile(target); string(data) != "not an API key" {
		t.Errorf("its target now holds %q", data)
	}
}

func TestRekeyReportsAnUnreadableAccount(t *testing.T) {
	s := NewClaudeAccounts(t.TempDir(), store.CredentialKeys{Current: testCredentialKey()})
	a, err := s.Create("ci", ClaudeAccountAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := s.Dir(a.ID)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, dir); err != nil {
		t.Skip(err)
	}
	if got, err := s.RekeyAPIKeys(nil, true); err != nil || len(got.Problems) != 1 {
		t.Errorf("RekeyAPIKeys = %+v, %v, want one problem", got, err)
	}
}
