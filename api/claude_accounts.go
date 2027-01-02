package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/atomicfile"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

const (
	ClaudeAccountsDir = "claude-accounts"
	// HostClaudeAccount is the built-in account: claude runs with the
	// server's own environment and login, as it did before accounts.
	HostClaudeAccount = "host"

	ClaudeAccountLogin  = "login"
	ClaudeAccountAPIKey = "api_key"

	claudeAccountMetaFile = "artex-account.json"
	claudeAccountKeyFile  = "artex-api-key"
	// claudeAccountProfiles holds the account's Anthropic profiles, which
	// claude otherwise reads from ~/.config/anthropic, shared by every account.
	claudeAccountProfiles = "anthropic"

	maxClaudeAccountLabel = 100
	maxAPIKeyLen          = 512
	claudeStatusTimeout   = 20 * time.Second
)

var (
	ErrClaudeAccountNotFound = errors.New("claude account not found")
	claudeAccountIDRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// ClaudeAccount is an account's metadata. It never holds a secret.
type ClaudeAccount struct {
	ID               string `json:"id"`
	Label            string `json:"label"`
	Kind             string `json:"kind"`
	LoggedIn         bool   `json:"logged_in"`
	AuthMethod       string `json:"auth_method,omitempty"`
	Email            string `json:"email,omitempty"`
	OrgName          string `json:"org_name,omitempty"`
	SubscriptionType string `json:"subscription_type,omitempty"`
	// KeyEncrypted says an api_key account's key is stored encrypted under
	// ARTEX_CREDENTIAL_KEY rather than in plaintext.
	KeyEncrypted bool   `json:"key_encrypted,omitempty"`
	StatusError  string `json:"status_error,omitempty"`
	CreatedAt    string `json:"created_at"`
	CheckedAt    string `json:"checked_at,omitempty"`
}

// ClaudeAccounts keeps named Claude accounts under <data>/claude-accounts.
// Each account directory is its CLAUDE_CONFIG_DIR, so the real claude CLI
// writes its login, settings and transcripts there; ARTEX writes only its
// metadata and, for an api_key account, the key.
type ClaudeAccounts struct {
	dir  string
	keys store.CredentialKeys
	mu   sync.Mutex
}

// NewClaudeAccounts opens the accounts of dataDir. keys encrypt API keys as
// they do stored credentials.
func NewClaudeAccounts(dataDir string, keys store.CredentialKeys) *ClaudeAccounts {
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	return &ClaudeAccounts{dir: filepath.Join(dataDir, ClaudeAccountsDir), keys: keys}
}

// Encrypted reports whether new API keys are stored encrypted.
func (s *ClaudeAccounts) Encrypted() bool {
	return s.keys.Current != nil
}

// Dir is account id's CLAUDE_CONFIG_DIR.
func (s *ClaudeAccounts) Dir(id string) string {
	return filepath.Join(s.dir, id)
}

func validClaudeAccountID(id string) bool {
	return id != HostClaudeAccount && claudeAccountIDRe.MatchString(id)
}

func (s *ClaudeAccounts) List() ([]ClaudeAccount, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return []ClaudeAccount{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []ClaudeAccount{}
	for _, e := range entries {
		if !e.IsDir() || !validClaudeAccountID(e.Name()) {
			continue
		}
		if a, err := s.Get(e.Name()); err == nil {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b ClaudeAccount) int { return strings.Compare(a.CreatedAt, b.CreatedAt) })
	return out, nil
}

func (s *ClaudeAccounts) Get(id string) (ClaudeAccount, error) {
	var a ClaudeAccount
	if !validClaudeAccountID(id) {
		return a, ErrClaudeAccountNotFound
	}
	data, err := os.ReadFile(filepath.Join(s.Dir(id), claudeAccountMetaFile)) //nolint:gosec // id matched claudeAccountIDRe
	if errors.Is(err, os.ErrNotExist) {
		return a, ErrClaudeAccountNotFound
	}
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return a, fmt.Errorf("claude account %s: %w", id, err)
	}
	a.ID = id
	if a.Kind == ClaudeAccountAPIKey {
		// A rekey encrypts the key without touching the metadata.
		if key, err := os.ReadFile(filepath.Join(s.Dir(id), claudeAccountKeyFile)); err == nil { //nolint:gosec // id matched claudeAccountIDRe
			a.KeyEncrypted = strings.HasPrefix(string(key), "enc:")
		}
	}
	return a, nil
}

func validateClaudeAccountLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	switch {
	case label == "":
		return "", errors.New("a label is required")
	case len(label) > maxClaudeAccountLabel:
		return "", fmt.Errorf("the label is longer than %d bytes", maxClaudeAccountLabel)
	case strings.IndexFunc(label, unicode.IsControl) >= 0:
		return "", errors.New("the label holds a control character")
	}
	return label, nil
}

// claudeAccountSlug turns a label into an id stem: lowercase letters and
// digits, other runs as one dash.
func claudeAccountSlug(label string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(label) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			dash = false
		} else {
			dash = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" || slug == HostClaudeAccount {
		slug = "account"
	}
	return slug
}

// Create makes a new account directory, 0700 since the claude CLI does not
// restrict the directories it writes, and records its metadata. The id comes
// from the label, with a number added when it is taken.
func (s *ClaudeAccounts) Create(label, kind string) (ClaudeAccount, error) {
	var a ClaudeAccount
	label, err := validateClaudeAccountLabel(label)
	if err != nil {
		return a, err
	}
	if kind != ClaudeAccountLogin && kind != ClaudeAccountAPIKey {
		return a, fmt.Errorf("unknown account kind %q", kind)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return a, err
	}
	slug := claudeAccountSlug(label)
	id := slug
	for n := 2; ; n++ {
		err = os.Mkdir(s.Dir(id), 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || n > 1000 {
			return a, err
		}
		id = fmt.Sprintf("%s-%d", slug, n)
	}
	if err := os.Mkdir(filepath.Join(s.Dir(id), claudeAccountProfiles), 0o700); err != nil {
		os.RemoveAll(s.Dir(id))
		return a, err
	}
	a = ClaudeAccount{ID: id, Label: label, Kind: kind, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := s.save(a); err != nil {
		os.RemoveAll(s.Dir(id))
		return a, err
	}
	return a, nil
}

func (s *ClaudeAccounts) save(a ClaudeAccount) error {
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.Dir(a.ID), claudeAccountMetaFile), data)
}

// writeFileAtomic writes path 0600 through a temporary file in its directory.
func writeFileAtomic(path string, data []byte) error {
	return replaceFile(path, data, nil)
}

// replaceFile is writeFileAtomic keeping the mode and owner of old, the file
// it replaces, when that is not nil.
func replaceFile(path string, data []byte, old os.FileInfo) error {
	tmp, err := atomicfile.Temp(path, data, old)
	if err != nil {
		return err
	}
	if old != nil {
		now, err := os.Lstat(path) //nolint:gosec // path is in an account directory with a validated id
		if err == nil && !os.SameFile(now, old) {
			err = errors.New("it changed meanwhile; run the command again")
		}
		if err != nil {
			os.Remove(tmp) //nolint:gosec // the temporary file created above
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil { //nolint:gosec // path is in an account directory with a validated id
		os.Remove(tmp) //nolint:gosec // the temporary file created above
		return err
	}
	return nil
}

func validateAPIKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	switch {
	case key == "":
		return "", errors.New("an API key is required")
	case len(key) > maxAPIKeyLen:
		return "", errors.New("the API key is too long")
	case strings.IndexFunc(key, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return "", errors.New("the API key holds whitespace or a control character")
	}
	return key, nil
}

// SetAPIKey stores an api_key account's key, encrypted when a credential
// key is set and in plaintext otherwise, as stored credentials are.
func (s *ClaudeAccounts) SetAPIKey(id, key string) error {
	key, err := validateAPIKey(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.Get(id)
	if err != nil {
		return err
	}
	if a.Kind != ClaudeAccountAPIKey {
		return fmt.Errorf("claude account %s is not an api_key account", id)
	}
	stored, err := s.keys.Seal(key, store.ClaudeAPIKeyPlace(id))
	if err != nil {
		return fmt.Errorf("encrypt API key: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(s.Dir(id), claudeAccountKeyFile), []byte(stored)); err != nil {
		return err
	}
	a.KeyEncrypted = s.Encrypted()
	return s.save(a)
}

func (s *ClaudeAccounts) apiKey(id string) (string, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir(id), claudeAccountKeyFile)) //nolint:gosec // id matched claudeAccountIDRe
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("claude account %s has no API key stored", id)
	}
	if err != nil {
		return "", err
	}
	key, _, err := s.keys.Open(strings.TrimSpace(string(data)), store.ClaudeAPIKeyPlace(id))
	if err != nil {
		return "", fmt.Errorf("claude account %s: decrypt API key: %w", id, err)
	}
	return key, nil
}

// StoredAPIKeys returns the accounts' API keys as they are stored, leaving
// out any it cannot read.
func (s *ClaudeAccounts) StoredAPIKeys() ([]string, error) {
	ids, err := s.dirIDs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if data, err := os.ReadFile(filepath.Join(s.Dir(id), claudeAccountKeyFile)); err == nil { //nolint:gosec // id matched claudeAccountIDRe
			out = append(out, strings.TrimSpace(string(data)))
		}
	}
	return out, nil
}

// dirIDs lists the account directories, also those whose metadata is damaged.
func (s *ClaudeAccounts) dirIDs() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if !validClaudeAccountID(e.Name()) {
			continue
		}
		// One that cannot be read is kept, so that a rekey reports it.
		if info, err := os.Stat(s.Dir(e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) || err == nil && info.IsDir() {
			ids = append(ids, e.Name())
		}
	}
	return ids, nil
}

// RekeyAPIKeys does for the accounts' API keys what Store.RekeyCredentials
// does for passwords, replacing each file atomically.
func (s *ClaudeAccounts) RekeyAPIKeys(copied map[string]bool, dryRun bool) (store.RekeyResult, error) {
	var res store.RekeyResult
	ids, err := s.dirIDs()
	if err != nil {
		return res, err
	}
	for _, id := range ids {
		state, err := s.rekeyAPIKey(id, copied, dryRun)
		if err == nil {
			res.Count(state)
			continue
		}
		// Without a key it is a login account, or was removed meanwhile.
		if _, statErr := os.Lstat(filepath.Join(s.Dir(id), claudeAccountKeyFile)); !errors.Is(statErr, os.ErrNotExist) {
			res.Problems = append(res.Problems, fmt.Sprintf("API key of Claude account %s: %v", id, err))
		}
	}
	return res, nil
}

// removeKeyLeftovers removes the temporary files an interrupted rekey left,
// so no copy of the key outlives the next rotation.
func (s *ClaudeAccounts) removeKeyLeftovers(id string) error {
	entries, err := os.ReadDir(s.Dir(id))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), claudeAccountKeyFile+atomicfile.TempSuffix) {
			if err := os.Remove(filepath.Join(s.Dir(id), e.Name())); err != nil { //nolint:gosec // id matched claudeAccountIDRe
				return err
			}
		}
	}
	return nil
}

func (s *ClaudeAccounts) rekeyAPIKey(id string, copied map[string]bool, dryRun bool) (store.SecretState, error) {
	path := filepath.Join(s.Dir(id), claudeAccountKeyFile)
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is not a regular file", path)
	}
	if !dryRun {
		if err := s.removeKeyLeftovers(id); err != nil {
			return 0, err
		}
	}
	data, err := os.ReadFile(path) //nolint:gosec // id matched claudeAccountIDRe
	if err != nil {
		return 0, err
	}
	stored := strings.TrimSpace(string(data))
	if stored == "" {
		return 0, fmt.Errorf("%s is empty", path)
	}
	place := store.ClaudeAPIKeyPlace(id)
	key, state, err := s.keys.Open(stored, place)
	if err != nil {
		return 0, err
	}
	if copied[stored] {
		return 0, store.ErrCopiedSecret
	}
	if state == store.SecretCurrent || dryRun {
		return state, nil
	}
	sealed, err := s.keys.Seal(key, place)
	if err != nil {
		return 0, err
	}
	return state, replaceFile(path, []byte(sealed), info)
}

func (s *ClaudeAccounts) Remove(id string) error {
	if _, err := s.Get(id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.RemoveAll(s.Dir(id)) //nolint:gosec // Get accepted id, so it matched claudeAccountIDRe
}

// claudeAuthVars are the variables through which claude picks its
// credentials, config and profile directories, API provider and endpoint.
// An account replaces all of them. ANTHROPIC_BASE_URL and
// ANTHROPIC_CUSTOM_HEADERS are among them: set for the server's own
// credentials, they point at a gateway, which would otherwise receive the
// account's login token or key.
var claudeAuthVars = []string{
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_AUTH_TOKEN",
	"CLAUDE_CODE_OAUTH_TOKEN",
	"CLAUDE_CONFIG_DIR",
	"CLAUDE_SECURESTORAGE_CONFIG_DIR",
	"CLAUDE_CODE_SIMPLE",
	"ANTHROPIC_PROFILE",
	"ANTHROPIC_CONFIG_DIR",
	"ANTHROPIC_FEDERATION_RULE_ID",
	"ANTHROPIC_ORGANIZATION_ID",
	"ANTHROPIC_IDENTITY_TOKEN",
	"ANTHROPIC_IDENTITY_TOKEN_FILE",
	"ANTHROPIC_SERVICE_ACCOUNT_ID",
	"ANTHROPIC_WORKSPACE_ID",
	"ANTHROPIC_SCOPE",
	"ANTHROPIC_BASE_URL",
	"ANTHROPIC_CUSTOM_HEADERS",
}

func isClaudeAuthVar(name string) bool {
	return slices.Contains(claudeAuthVars, name) || strings.HasPrefix(name, "CLAUDE_CODE_USE_")
}

func isProxyVar(name string) bool {
	switch strings.ToUpper(name) {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
		return true
	}
	return false
}

func withoutEnv(env []string, drop func(name string) bool) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if !drop(name) {
			out = append(out, kv)
		}
	}
	return out
}

// WithoutProxyEnv drops the proxy variables, so a login or status check
// reaches Anthropic directly and never through the recording proxy.
func WithoutProxyEnv(env []string) []string {
	return withoutEnv(env, isProxyVar)
}

// Environ is base without the variables that choose claude's credentials,
// plus account id's: its config and profile directories and, for an api_key
// account, its key.
func (s *ClaudeAccounts) Environ(base []string, id string) ([]string, error) {
	a, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	env := append(withoutEnv(base, isClaudeAuthVar),
		"CLAUDE_CONFIG_DIR="+s.Dir(id),
		"ANTHROPIC_CONFIG_DIR="+filepath.Join(s.Dir(id), claudeAccountProfiles),
	)
	if a.Kind == ClaudeAccountAPIKey {
		key, err := s.apiKey(id)
		if err != nil {
			return nil, err
		}
		env = append(env, "ANTHROPIC_API_KEY="+key)
	}
	return env, nil
}

// Logout runs claude auth logout for a login account, so a credential kept
// outside its directory, such as in the macOS Keychain, goes with it.
func (s *ClaudeAccounts) Logout(ctx context.Context, claudeBin, id string) error {
	a, err := s.Get(id)
	if err != nil || a.Kind != ClaudeAccountLogin {
		return err
	}
	env, err := s.Environ(WithoutProxyEnv(os.Environ()), id)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, claudeStatusTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, claudeBin, "auth", "logout") //nolint:gosec // claudeBin is the operator's --claude-bin setting
	cmd.Env = env
	cmd.Dir = s.Dir(id)
	return cmd.Run()
}

type claudeAuthStatus struct {
	LoggedIn         bool   `json:"loggedIn"`
	AuthMethod       string `json:"authMethod"`
	Email            string `json:"email"`
	OrgName          string `json:"orgName"`
	SubscriptionType string `json:"subscriptionType"`
}

// CheckStatus runs claude auth status for account id and records what it
// reports. The CLI only reads what is stored: it never checks a key or
// token with Anthropic, so logged in means a credential is present.
func (s *ClaudeAccounts) CheckStatus(ctx context.Context, claudeBin, id string) (ClaudeAccount, error) {
	env, err := s.Environ(WithoutProxyEnv(os.Environ()), id)
	if err != nil {
		return ClaudeAccount{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, claudeStatusTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, claudeBin, "auth", "status", "--json") //nolint:gosec // claudeBin is the operator's --claude-bin setting
	cmd.Env = env
	cmd.Dir = s.Dir(id)
	out, runErr := cmd.Output()
	var st claudeAuthStatus
	parseErr := json.Unmarshal(out, &st)

	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.Get(id)
	if err != nil {
		return a, err
	}
	a.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	if parseErr != nil {
		a.LoggedIn = false
		a.StatusError = "claude auth status failed"
		if runErr != nil {
			a.StatusError += ": " + runErr.Error()
		}
	} else {
		a.LoggedIn, a.AuthMethod, a.Email, a.OrgName, a.SubscriptionType = st.LoggedIn, st.AuthMethod, st.Email, st.OrgName, st.SubscriptionType
		a.StatusError = ""
	}
	return a, s.save(a)
}
