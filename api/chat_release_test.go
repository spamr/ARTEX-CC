package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/identity"
)

func TestRunnerReleasesClaimsWhenClaudeExits(t *testing.T) {
	dataDir := t.TempDir()
	base, err := WriteMCPConfig(dataDir, "localhost:9400", "tok")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := identity.NewSigner(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	store := newTestChatStore(t)
	r := NewRunner(writeFakeClaude(t, "exit 1\n"), base, dataDir, 2)
	r.SetIdentitySigner(signer)
	bindTestRunner(t, r, store, NewHub())
	var mu sync.Mutex
	var released []string
	r.SetClaimReleaser(func(_ context.Context, holder string) (int64, error) {
		mu.Lock()
		defer mu.Unlock()
		released = append(released, holder)
		return 1, nil
	})

	conv, err := store.Create(CreateConversationRequest{Title: "dies"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return !r.Running(conv.ID) })
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(released) == 1
	})
	mu.Lock()
	defer mu.Unlock()
	if released[0] != "id:chat/"+conv.ID {
		t.Errorf("released %q, want the conversation's identity holder", released[0])
	}
}

func TestRunnerStartsClaudeInItsOwnWorkspace(t *testing.T) {
	dataDir := t.TempDir()
	base, err := WriteMCPConfig(dataDir, "localhost:9400", "tok")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := identity.NewSigner(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	bin := writeFakeClaude(t, `id=$(basename "$PWD")
pwd > `+out+`/$id.cwd
while [ $# -gt 0 ]; do
  case "$1" in
    --settings) cat "$2" > `+out+`/$id.settings; echo "$2" > `+out+`/$id.settings-path ;;
    --mcp-config) echo "$2" > `+out+`/$id.mcp ;;
  esac
  shift
done
`)
	store := newTestChatStore(t)
	r := NewRunner(bin, base, dataDir, 2)
	r.SetIdentitySigner(signer)
	bindTestRunner(t, r, store, NewHub())

	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	for range 2 {
		conv, err := store.Create(CreateConversationRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return !r.Running(conv.ID) })

		cwd := read(conv.ID + ".cwd")
		if want := filepath.Join(dataDir, chatWorkspacesDir, conv.ID); cwd != want {
			t.Errorf("cwd = %q, want %q", cwd, want)
		}
		if mcp := read(conv.ID + ".mcp"); strings.HasPrefix(mcp, cwd+string(filepath.Separator)) {
			t.Errorf("conversation MCP config %q is inside its workspace", mcp)
		}
		if path := read(conv.ID + ".settings-path"); filepath.Dir(path) != filepath.Join(dataDir, "chat-mcp") {
			t.Errorf("settings file %q is not under chat-mcp", path)
		} else if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("settings file left behind: %v", err)
		}
		got := read(conv.ID + ".settings")
		for _, want := range []string{
			"Read(/" + filepath.ToSlash(dataDir) + "/identity.key)",
			"Read(/" + filepath.ToSlash(cwd) + "?*)",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("settings %s lack %s", got, want)
			}
		}
	}
}

func TestWorkspaceDenySettingsLeaveOnlyTheOwnWorkspace(t *testing.T) {
	const id = "ab-cd"
	dataDir := t.TempDir()
	for _, f := range []string{"identity.key", "mcp-config.json", ".artex.json", "chat-mcp/x.json", "traffic/_ca/key.pem", "workspace/notes.txt", "notes.txt", "chat"} {
		path := filepath.Join(dataDir, f)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := workspaceDenySettings(dataDir, id, "")
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Permissions struct {
			Deny []string `json:"deny"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal([]byte(data), &settings); err != nil {
		t.Fatal(err)
	}
	var patterns []string
	for _, rule := range settings.Permissions.Deny {
		if p, ok := strings.CutPrefix(rule, "Read("); ok {
			if !slices.Contains(settings.Permissions.Deny, "Edit("+p) {
				t.Errorf("no Edit rule matching %s", rule)
			}
			// filepath.Match needs a class's trailing '-' escaped.
			patterns = append(patterns, strings.ReplaceAll(strings.TrimPrefix(strings.TrimSuffix(p, ")"), "/"), "-]", `\-]`))
		}
	}
	denied := func(path string) bool {
		for _, p := range patterns {
			for q := path; q != filepath.Dir(q); q = filepath.Dir(q) {
				if ok, err := filepath.Match(p, q); err != nil {
					t.Fatalf("pattern %s: %v", p, err)
				} else if ok {
					return true
				}
			}
		}
		return false
	}
	ws := filepath.Join(dataDir, chatWorkspacesDir)
	for _, rel := range []string{
		"identity.key", "identity.key.123", "mcp-config.json", ".artex.json", "auth.json", "auth.json.tmp",
		"chat-mcp/x.json", "traffic/_ca/key.pem", "workspace/notes.txt", "notes.txt",
		chatWorkspacesDir + "/ab-ce/f", chatWorkspacesDir + "/0b-cd/f", chatWorkspacesDir + "/ab",
		chatWorkspacesDir + "/ab-cd0/f", chatWorkspacesDir + "/ab-c/f",
	} {
		if !denied(filepath.Join(dataDir, rel)) {
			t.Errorf("%s is not denied", rel)
		}
	}
	for _, path := range []string{filepath.Join(ws, id, "f"), filepath.Join(ws, id, "sub", "f")} {
		if denied(path) {
			t.Errorf("%s in the own workspace is denied", path)
		}
	}
}

func TestWorkspaceDenySettingsCoverSymlinkTarget(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	got, err := workspaceDenySettings(link, "ab-cd", "")
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{link, resolved} {
		if want := "Read(/" + filepath.ToSlash(d) + "/identity.key)"; !strings.Contains(got, want) {
			t.Errorf("settings %s lack %s", got, want)
		}
	}
}
