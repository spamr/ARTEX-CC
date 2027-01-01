package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func testHash(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func parsePassword(t *testing.T, s string) WebPassword {
	t.Helper()
	p, err := ReadWebPassword(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadWebPassword(t *testing.T) {
	hash := testHash(t, "correct horse")
	for in, login := range map[string]string{
		"correct horse":                      "correct horse",
		"correct horse\n":                    "correct horse",
		"correct horse\r\n":                  "correct horse",
		" spaces stay ":                      " spaces stay ",
		"pässwörter":                         "pässwörter",
		"$20 a month":                        "$20 a month",
		"$ecret$tuff: {x}":                   "$ecret$tuff: {x}",
		"a {SHA} $6$ inside":                 "a {SHA} $6$ inside",
		strings.Repeat("x", 72):              strings.Repeat("x", 72),
		hash + "\n":                          "correct horse",
		strings.Replace(hash, "2a", "2b", 1): "correct horse",
		strings.Replace(hash, "2a", "2y", 1): "correct horse",
	} {
		got, err := parsePassword(t, in).Hash()
		if err != nil {
			t.Fatal(err)
		}
		if bcrypt.CompareHashAndPassword([]byte(got), []byte(login)) != nil {
			t.Errorf("%q does not let %q log in", in, login)
		}
	}
	if _, err := ReadWebPassword(strings.NewReader(hash[:4] + "15" + hash[6:])); err != nil {
		t.Errorf("cost 15: %v", err)
	}
	for name, in := range map[string]string{
		"empty":              "",
		"newline":            "\n",
		"blank":              "          \n",
		"7 bytes":            "s3cret!\n",
		"73 bytes":           strings.Repeat("s3cret!-", 9) + "x",
		"over the limit":     strings.Repeat("s3cret!-", 10000),
		"two lines":          "s3cret!-one\ns3cret!-two\n",
		"NUL":                "s3cret!-\x00-more",
		"byte order mark":    "\xef\xbb\xbfs3cret!-more",
		"Latin-1":            "s3cret!-\xe9t\xe9",
		"truncated hash":     hash[:59],
		"hash with a suffix": hash + "x",
		"htpasswd line":      "admin:" + hash,
		"unknown version":    strings.Replace(hash, "2a", "2x", 1),
		"cost out of range":  hash[:4] + "99" + hash[6:],
		"cost too high":      hash[:4] + "16" + hash[6:],
		"apr1":               "$apr1$s3cretsa$s3crets3crets3crets3cr",
		"htpasswd default":   "admin:$apr1$s3cretsa$s3crets3crets3crets3cr",
		"SHA-1":              "{SHA}s3crets3crets3crets3crets3cr=",
		"htpasswd SHA-1":     "admin:{SHA}s3crets3crets3crets3crets3cr=",
		"salted SHA-512":     "{ssha512}s3crets3crets3cret",
		"MD5 crypt":          "$1$s3cret$s3crets3crets3cret",
		"SHA-256 crypt":      "$5$s3cret$s3crets3crets3cret",
		"shadow line":        "root:$6$s3cret$s3crets3crets3cret:19000:0:99999:7:::",
		"yescrypt":           "$y$j9T$s3cret$s3crets3crets3cret",
		"Argon2":             "$argon2id$v=19$m=65536,t=3,p=4$s3cret$s3crets3cret",
		"PBKDF2":             "$pbkdf2-sha512$310000$s3cret$s3crets3cret",
		"hash and more":      hash + "\ns3cret!-more",
	} {
		_, err := ReadWebPassword(strings.NewReader(in))
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), hash[7:20]) {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
}

// privateDir is t.TempDir without the group's write access some umasks leave.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReadWebPasswordFile(t *testing.T) {
	dir := privateDir(t)
	write := func(name, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good", "correct horse\n", 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Skip(err)
	}
	for _, path := range []string{good, link, write("read-only", "correct horse\n", 0o400)} {
		if _, err := ReadWebPasswordFile(path, tools.ExecConfig{}); err != nil {
			t.Error(err)
		}
	}

	bad := map[string]string{
		filepath.Join(dir, "missing"):    "no such file",
		dir:                              "not a regular file",
		write("empty", "", 0o600):        "empty",
		write("short", "s3cret!", 0o600): "at least 8",
	}
	if runtime.GOOS != "windows" {
		bad[write("group", "s3cret!-one", 0o640)] = "chmod 600"
		bad[write("world", "s3cret!-one", 0o604)] = "chmod 600"
		bad[write("writable", "s3cret!-one", 0o620)] = "chmod 600"
		pipe := filepath.Join(dir, "pipe")
		mkfifo(t, pipe)
		bad[pipe] = "not a regular file"
		if os.Geteuid() != 0 {
			bad[write("denied", "s3cret!-one", 0o000)] = "permission denied"
		}
	}
	for path, want := range bad {
		_, err := ReadWebPasswordFile(path, tools.ExecConfig{})
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: %v, want an error with %q", path, err, want)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error quotes the password: %v", path, err)
		}
	}

	if runtime.GOOS != "windows" && os.Geteuid() > 0 {
		ec := tools.ExecConfig{Drop: true, UID: max(1, os.Geteuid()-5), GID: 1}
		if _, err := ReadWebPasswordFile(good, ec); err == nil || !strings.Contains(err.Error(), "agents' commands can run as") {
			t.Errorf("a file of an executor id: %v", err)
		}
	}
}

func TestPrivatePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such permissions")
	}
	dir, err := filepath.EvalSymlinks(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	mkdir := func(name string, mode os.FileMode) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	mkdir("good", 0o755)
	mkdir("good/..2026", 0o755)
	mkdir("group", 0o775)
	mkdir("world", 0o757)
	mkdir("world/inner", 0o700)
	mkdir("sticky", 0o777|os.ModeSticky)
	mkdir("sticky/inner", 0o700)
	for _, f := range []string{"good/..2026/pw", "group/pw", "world/pw", "world/inner/pw", "sticky/pw", "sticky/inner/pw"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("correct horse\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link("..2026", "good/..data")
	link("..data/pw", "good/pw")
	link(filepath.Join(dir, "good", "pw"), "absolute")
	link("good/..data/../pw", "dots")
	link("../good/pw", "world/link")
	link("../good/pw", "sticky/link")
	link("world/link", "through-world")
	link("sticky/link", "through-sticky")
	link("world/pw", "into-world")
	link("world/inner", "inner")
	link("loop", "loop")
	t.Chdir(dir)
	for path, want := range map[string]string{
		"good/pw":          "",
		"./good//./pw":     "",
		"absolute":         "",
		"dots":             "",
		"good/../good/pw":  "",
		"sticky/inner/pw":  "",
		"group/pw":         "chmod go-w",
		"world/pw":         "chmod go-w",
		"world/inner/pw":   "chmod go-w",
		"world/link":       "chmod go-w",
		"world/../good/pw": "chmod go-w",
		"through-world":    "chmod go-w",
		"into-world":       "chmod go-w",
		"inner/pw":         "chmod go-w",
		"sticky/pw":        "a directory of its own",
		"sticky/link":      "a directory of its own",
		"through-sticky":   "a directory of its own",
		"loop":             "too many symbolic links",
		"good/pw/more":     "not a directory",
		"good/missing":     "no such file",
		"good":             "not a regular file",
	} {
		for _, p := range []string{path, dir + "/" + path} {
			_, err := ReadWebPasswordFile(p, tools.ExecConfig{})
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s: %v, want %q", p, err, want)
			}
		}
	}
}

func TestReadWebPasswordFileAsksTheKernel(t *testing.T) {
	path := filepath.Join(privateDir(t), "pw")
	if err := os.WriteFile(path, []byte("correct horse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	real := executorCanOpen
	t.Cleanup(func() { executorCanOpen = real })
	ec := tools.ExecConfig{Drop: true, UID: 1<<31 - 1 - execIDRange, GID: 1}
	for _, open := range []bool{false, true} {
		executorCanOpen = func(string, tools.ExecConfig) bool { return open }
		if _, err := ReadWebPasswordFile(path, ec); (err != nil) != open {
			t.Errorf("an executor can open it: %v, error %v", open, err)
		}
	}
}

func TestReadWebPasswordFileAsRoot(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux")
	}
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte("correct horse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for d := path; d != "/"; d = filepath.Dir(d) {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() && fi.Mode().Perm()&0o001 == 0 {
			if err := os.Chmod(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	ec := tools.ExecConfig{Drop: true, UID: DefaultExecID, GID: DefaultExecID}
	if _, err := ReadWebPasswordFile(path, ec); err != nil {
		t.Error(err)
	}
	if _, err := ReadWebPasswordFile(path, tools.ExecConfig{Drop: true, UID: 1<<31 - 2 - execIDRange, GID: 1}); err != nil {
		t.Errorf("executor ids that may not be mapped: %v", err)
	}
	if executorCanOpen(path, ec) {
		t.Error("an executor can open a private file")
	}
	if err := os.Chown(path, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadWebPasswordFile(path, ec); err != nil {
		t.Errorf("a private file of the host's user: %v", err)
	}
	if err := os.Chown(path, DefaultExecID+7, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadWebPasswordFile(path, ec); err == nil {
		t.Error("a file that belongs to an executor id was accepted")
	}
	if err := os.Chown(path, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if !executorCanOpen(path, ec) {
		t.Error("the executor check does not see a readable file")
	}
	if _, err := ReadWebPasswordFile(path, ec); err == nil {
		t.Error("a world-readable file was accepted")
	}
}

func TestUsePasswordFile(t *testing.T) {
	dir := t.TempDir()
	start := func(content string, wantReplaced bool) (*API, http.Handler) {
		t.Helper()
		a := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
		if replaced, err := a.UsePasswordFile(parsePassword(t, content), "/pw"); err != nil || replaced != wantReplaced {
			t.Fatalf("replaced = %v, %v, want %v", replaced, err, wantReplaced)
		}
		if set, tok := LoginState(dir); !set || tok != "" {
			t.Fatalf("LoginState = %v %q", set, tok)
		}
		return a, a.Handler()
	}
	live := func(h http.Handler, c *http.Cookie) bool {
		return authDo(h, "GET", authedPath, "", c).Code == http.StatusOK
	}

	token, err := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true)).IssueSetupToken()
	if err != nil || token == "" {
		t.Fatal(token, err)
	}
	a, h := start("correct horse\n", false)
	if w := authDo(h, "POST", "/api/auth/init", `{"password":"another one","setup_token":"`+token+`"}`); w.Code != http.StatusConflict {
		t.Errorf("init with an earlier setup token: %d", w.Code)
	}
	if w := authDo(h, "GET", authedPath, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no cookie: %d", w.Code)
	}
	cookie := loginCookie(t, h, "correct horse")
	w := authDo(h, "POST", "/api/auth/change-password", `{"current_password":"correct horse","new_password":"battery staple"}`, cookie)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "ARTEX_WEB_PASSWORD_FILE") {
		t.Errorf("change-password: %d %s", w.Code, w.Body)
	}
	if err := a.files.Delete(authFile); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"", token} {
		if w := authDo(h, "POST", "/api/auth/init", `{"password":"another one","setup_token":"`+tok+`"}`); w.Code != http.StatusForbidden {
			t.Errorf("init after auth.json was deleted: %d", w.Code)
		}
	}

	_, h = start("correct horse\n", false)
	cookie = loginCookie(t, h, "correct horse")
	_, h = start("correct horse", false)
	if !live(h, cookie) {
		t.Error("a restart with the same password ended the session")
	}

	hash := testHash(t, "battery staple")
	_, h = start(hash, true)
	if live(h, cookie) {
		t.Error("the session outlived a changed password")
	}
	if w := authDo(h, "POST", "/api/auth/login", `{"password":"correct horse"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("the replaced password: %d", w.Code)
	}
	if w := authDo(h, "POST", "/api/auth/login", `{"password":"`+hash+`"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("the hash as the password: %d", w.Code)
	}
	cookie = loginCookie(t, h, "battery staple")
	_, h = start(hash+"\n", false)
	if !live(h, cookie) {
		t.Error("a restart with the same hash ended the session")
	}

	plain := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
	if tok, err := plain.IssueSetupToken(); err != nil || tok != "" {
		t.Fatalf("without the file: token %q, %v", tok, err)
	}
	if w := authDo(plain.Handler(), "POST", "/api/auth/change-password", `{"current_password":"battery staple","new_password":"chosen in the UI"}`, cookie); w.Code != http.StatusOK {
		t.Fatalf("change-password without the file: %d %s", w.Code, w.Body)
	}
	_, h = start(hash, true)
	if w := authDo(h, "POST", "/api/auth/login", `{"password":"chosen in the UI"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("a password set in the UI outlived the file: %d", w.Code)
	}
}

func TestUsePasswordFileFailsWithoutStorage(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a := New(nil, nil, 1, 1, WithDataDir(file), WithAuthRequired(true))
	if _, err := a.UsePasswordFile(parsePassword(t, "correct horse"), "/pw"); err == nil {
		t.Error("no error where the password cannot be stored")
	}
}

func TestSetWebPassword(t *testing.T) {
	dir := t.TempDir()
	next := parsePassword(t, "battery staple")
	if _, err := SetWebPassword(dir, next); err == nil || !strings.Contains(err.Error(), "holds no engagement") {
		t.Fatalf("a directory serve never used: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, authFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("auth.json in a directory serve never used: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mcp-config.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
	h := a.Handler()
	w := authDo(h, "POST", "/api/auth/init", initBody(t, a, "correct horse"))
	if w.Code != http.StatusOK {
		t.Fatalf("init: %d", w.Code)
	}
	cookie := sessionFrom(t, w)
	if _, err := SetWebPassword(dir, next); err != nil {
		t.Fatal(err)
	}
	if w := authDo(h, "GET", authedPath, "", cookie); w.Code != http.StatusUnauthorized {
		t.Errorf("the session outlived the reset: %d", w.Code)
	}
	if w := authDo(h, "POST", "/api/auth/login", `{"password":"correct horse"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("the old password after the reset: %d", w.Code)
	}
	loginCookie(t, h, "battery staple")
}

func TestSetWebPasswordBeforeSetupEndsTheToken(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".artex.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
	body := initBody(t, a, "someone else's")
	if _, err := SetWebPassword(dir, parsePassword(t, "battery staple")); err != nil {
		t.Fatal(err)
	}
	if w := authDo(a.Handler(), "POST", "/api/auth/init", body); w.Code != http.StatusConflict {
		t.Errorf("setup token after the password was set: %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, setupTokenFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("setup token file: %v", err)
	}
}

func TestSetWebPasswordNamesThePasswordFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".artex.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
	if _, err := a.UsePasswordFile(parsePassword(t, "correct horse"), "/pw"); err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"battery staple", "another staple"} {
		if file, err := SetWebPassword(dir, parsePassword(t, next)); err != nil || file != "/pw" {
			t.Errorf("while serve uses a file: %q, %v", file, err)
		}
	}
	cookie := loginCookie(t, a.Handler(), "another staple")
	plain := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
	if tok, err := plain.IssueSetupToken(); err != nil || tok != "" {
		t.Fatalf("token %q, %v", tok, err)
	}
	if w := authDo(plain.Handler(), "GET", authedPath, "", cookie); w.Code != http.StatusOK {
		t.Errorf("a start without the file ended the session: %d", w.Code)
	}
	if file, err := SetWebPassword(dir, parsePassword(t, "battery staple")); err != nil || file != "" {
		t.Errorf("after a start without the file: %q, %v", file, err)
	}
}

func TestCheckServeUserRefusesAnotherUsersDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no uids")
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "mcp-config.json")
	if os.Geteuid() == 0 {
		if err := os.WriteFile(config, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(config, 1000, 1000); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Symlink("/", config); err != nil {
		t.Fatal(err)
	}
	if _, err := SetWebPassword(dir, parsePassword(t, "battery staple")); err == nil || !strings.Contains(err.Error(), "as the user serve runs as") {
		t.Errorf("= %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, authFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("auth.json was written: %v", err)
	}
}

func TestLoginStateWritersTakeTheLock(t *testing.T) {
	next := parsePassword(t, testHash(t, "correct horse"))
	post := func(path, body string) func(*API, string, *http.Cookie) {
		return func(a *API, _ string, cookie *http.Cookie) { authDo(a.Handler(), "POST", path, body, cookie) }
	}
	for name, run := range map[string]func(a *API, dir string, cookie *http.Cookie){
		"login":           post("/api/auth/login", `{"password":"correct horse"}`),
		"setup":           post("/api/auth/init", `{"password":"correct horse"}`),
		"password change": post("/api/auth/change-password", `{"current_password":"correct horse","new_password":"battery staple"}`),
		"logout":          post("/api/auth/logout", ""),
		"setup token":     func(a *API, _ string, _ *http.Cookie) { _, _ = a.IssueSetupToken() },
		"password file":   func(a *API, _ string, _ *http.Cookie) { _, _ = a.UsePasswordFile(next, "/pw") },
		"web-password":    func(_ *API, dir string, _ *http.Cookie) { _, _ = SetWebPassword(dir, next) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".artex.json"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := SetWebPassword(dir, next); err != nil {
				t.Fatal(err)
			}
			a := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
			cookie := loginCookie(t, a.Handler(), "correct horse")
			unlock, err := NewFileStore(dir).Lock(authLockFile)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				run(a, dir, cookie)
			}()
			select {
			case <-done:
				t.Error("did not wait for the lock")
			case <-time.After(1500 * time.Millisecond):
			}
			unlock()
			<-done
		})
	}
}

// web-password holds the lock while serve wants to renew a session it read
// before; the renewal must not write the old password back.
func TestRenewalWaitsForAPasswordReset(t *testing.T) {
	dir := t.TempDir()
	a := New(nil, nil, 1, 1, WithDataDir(dir), WithAuthRequired(true))
	h := a.Handler()
	w := authDo(h, "POST", "/api/auth/init", initBody(t, a, "correct horse"))
	cookie := sessionFrom(t, w)
	cfg, _ := a.loadAuth()
	cfg.Sessions[0].Expires = time.Now().Add(time.Hour)
	if err := a.files.WriteJSON(authFile, cfg); err != nil {
		t.Fatal(err)
	}

	other := NewFileStore(dir)
	unlock, err := other.Lock(authLockFile)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		authDo(h, "GET", authedPath, "", cookie)
	}()
	select {
	case <-done:
		t.Fatal("the renewal did not wait for the lock")
	case <-time.After(200 * time.Millisecond):
	}
	hash := testHash(t, "battery staple")
	if err := writeWebPassword(other, AuthConfig{PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	unlock()
	<-done
	if cfg, _ := a.loadAuth(); cfg.PasswordHash != hash || len(cfg.Sessions) != 0 {
		t.Errorf("the renewal undid the reset: %d sessions", len(cfg.Sessions))
	}
}

func TestWorkspaceDenySettingsCoverThePasswordFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	target, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRunner("claude", "", t.TempDir(), 0)
	r.SetPasswordFile(link)
	got, err := workspaceDenySettings(r.dataDir, "ab-cd", r.passwordFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"Read(/" + filepath.ToSlash(link) + ")", "Edit(/" + filepath.ToSlash(link) + ")", "Read(/" + filepath.ToSlash(target) + ")"} {
		if !slices.Contains(strings.Split(got, `"`), rule) {
			t.Errorf("no %s", rule)
		}
	}
}
