package api

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const (
	maxPasswordLen      = 72 // bcrypt takes no more
	maxWebPasswordInput = 4 << 10
	maxBcryptCost       = 15 // each step doubles the work of a login attempt
)

var (
	bcryptMark = regexp.MustCompile(`\$2[a-z]?\$`)
	// otherHash matches a crypt or LDAP hash, also after a user name.
	otherHash  = regexp.MustCompile(`^([^:]*:)?(\$(1|5|6|7|y|gy|apr1|md5|sha1|s0|(argon2|scrypt|pbkdf2|bcrypt)[a-z0-9-]*)\$|(?i:\{(S?SHA|S?MD5|CRYPT|BCRYPT|SCRYPT|BLF|ARGON2|PBKDF2)[a-z0-9._-]*\}))`)
	bcryptHash = regexp.MustCompile(`^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$`)
)

// WebPassword is a checked web UI password, or the bcrypt hash of one.
type WebPassword struct {
	plain, hash string
}

// ReadWebPassword reads a password or a bcrypt hash of one, with or without a
// line break at the end. Its errors never quote what it read.
func ReadWebPassword(r io.Reader) (WebPassword, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxWebPasswordInput))
	if err != nil {
		return WebPassword{}, err
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	switch {
	case strings.TrimSpace(s) == "":
		return WebPassword{}, errors.New("the password is empty")
	case bcryptMark.MatchString(s):
		// A cut hash, or the user:hash line htpasswd prints, must not become
		// the password itself.
		cost, err := bcrypt.Cost([]byte(s))
		if err != nil || !bcryptHash.MatchString(s) {
			return WebPassword{}, errors.New("this looks like a bcrypt hash but is not a valid one: give the 60 characters from $2a$, $2b$ or $2y$ on and nothing else")
		}
		if cost > maxBcryptCost {
			return WebPassword{}, fmt.Errorf("the bcrypt hash has cost %d, and every login attempt would take that much work: use %d or less", cost, maxBcryptCost)
		}
		return WebPassword{hash: s}, nil
	case otherHash.MatchString(s):
		return WebPassword{}, errors.New("this looks like a password hash other than bcrypt, which would itself become the password: give a bcrypt hash (htpasswd -B, or artex-cc web-password --hash) or the password")
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }):
		return WebPassword{}, errors.New("the password must be one line of UTF-8 text without control or invisible characters")
	case len(s) < minPasswordLen:
		return WebPassword{}, fmt.Errorf("the password must be at least %d characters", minPasswordLen)
	case len(s) > maxPasswordLen:
		return WebPassword{}, fmt.Errorf("the password must be at most %d bytes", maxPasswordLen)
	}
	return WebPassword{plain: s}, nil
}

// ReadWebPasswordFile reads the web UI password from path, and refuses a file
// that agents' commands, which ec describes, or other users could read, change
// or replace.
func ReadWebPasswordFile(path string, ec tools.ExecConfig) (WebPassword, error) {
	real, err := privatePath(path, ec)
	if err != nil {
		return WebPassword{}, err
	}
	info, err := os.Stat(real)
	if err != nil {
		return WebPassword{}, err
	}
	// Opening a named pipe would wait for a writer.
	if !info.Mode().IsRegular() {
		return WebPassword{}, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(real) //nolint:gosec // path is the operator's ARTEX_WEB_PASSWORD_FILE
	if err != nil {
		return WebPassword{}, err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return WebPassword{}, err
	}
	if err := checkPrivateFile(real, info, ec); err != nil {
		return WebPassword{}, err
	}
	p, err := ReadWebPassword(f)
	if err != nil {
		return WebPassword{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

const maxPathLinks = 40 // as many as Linux follows

// privatePath returns path without symlinks, or an error when someone else
// could change what a directory or link on the way names. It goes from the
// root down and looks up each name only in directories that passed, so nobody
// it guards against can change the result before the caller opens it.
func privatePath(path string, ec tools.ExecConfig) (string, error) {
	if runtime.GOOS == "windows" {
		return path, nil
	}
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = wd + "/" + path
	}
	dir, links := "/", 0
	rest := strings.Split(path, "/")
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if err := checkPrivateDir(dir, info, ec); err != nil {
		return "", err
	}
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			dir = filepath.Dir(dir)
			continue
		}
		entry := filepath.Join(dir, name)
		if info, err = os.Lstat(entry); err != nil {
			return "", err
		}
		if info.IsDir() {
			if err := checkPrivateDir(entry, info, ec); err != nil {
				return "", err
			}
			dir = entry
			continue
		}
		if err := checkOwner(entry, info, ec); err != nil {
			return "", err
		}
		// The sticky bit keeps others from replacing an entry, but while it is
		// missing they can move or hard-link one of a trusted owner there. They
		// can do neither with a directory. Kubernetes mounts secrets read-only
		// in a directory with these permissions.
		parent, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if parent.Mode().Perm()&0o022 != 0 && !readOnlyMount(dir) {
			return "", fmt.Errorf("%s is directly in %s, where every user can create files: keep it in a directory of its own", entry, dir)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if strings.Join(rest, "") != "" {
				return "", fmt.Errorf("%s is not a directory", entry)
			}
			return entry, nil
		}
		if links++; links > maxPathLinks {
			return "", fmt.Errorf("%s: too many symbolic links", path)
		}
		target, err := os.Readlink(entry)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			dir = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return dir, nil
}

func checkPrivateDir(dir string, info os.FileInfo, ec tools.ExecConfig) error {
	if perm := info.Mode().Perm(); perm&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
		return fmt.Errorf("the directory %s has mode %04o, so other users, such as those agents' commands run as, may replace the password file: run chmod go-w on it", dir, perm)
	}
	return checkOwner(dir, info, ec)
}

// checkOwner refuses what belongs to an executor or, for a server that is not
// root, to another ordinary user: an owner can always change the mode.
func checkOwner(path string, info os.FileInfo, ec tools.ExecConfig) error {
	owner, ok := fileOwner(info)
	switch {
	case !ok:
	case ec.Drop && owner >= ec.UID && owner < ec.UID+execIDRange:
		return fmt.Errorf("%s belongs to uid %d, which agents' commands can run as (%d to %d): change its owner or ARTEX_EXEC_UID", path, owner, ec.UID, ec.UID+execIDRange-1)
	case os.Geteuid() != 0 && owner != 0 && owner != os.Geteuid():
		return fmt.Errorf("%s belongs to uid %d, which is neither root nor the user serve runs as (uid %d): change its owner", path, owner, os.Geteuid())
	}
	return nil
}

func checkPrivateFile(path string, info os.FileInfo, ec tools.ExecConfig) error {
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o, so other users, such as those agents' commands run as, may read or change it: run chmod 600 on it", path, perm)
	}
	if err := checkOwner(path, info, ec); err != nil {
		return err
	}
	if ec.Drop && executorCanOpen(path, ec) {
		return fmt.Errorf("agents' commands can read %s in spite of its mode: keep it on a file system that enforces permissions", path)
	}
	return nil
}

// executorCanOpen asks the kernel, since some mounts, such as those of Docker
// Desktop, may grant more than the mode says. An id this process cannot take
// on cannot run a command either, such as one that rootless Docker does not
// map, so that is not an error.
var executorCanOpen = func(path string, ec tools.ExecConfig) bool {
	readable := false
	_ = asExecutor(ec.UID, ec.GID, func() error {
		f, err := os.Open(path) //nolint:gosec // path is the operator's ARTEX_WEB_PASSWORD_FILE
		if err == nil {
			readable = true
			f.Close()
		}
		return nil
	})
	return readable
}

// Hash returns the bcrypt hash of p.
func (p WebPassword) Hash() (string, error) {
	if p.hash != "" {
		return p.hash, nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(p.plain), bcrypt.DefaultCost)
	return string(hash), err
}

func (p WebPassword) matches(hash string) bool {
	if p.hash != "" {
		return p.hash == hash
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(p.plain)) == nil
}

// UsePasswordFile makes p, read from path, the web UI password in place of a
// setup token, and refuses password changes in the web UI. It reports whether
// p replaced another password, which ends every session.
func (a *API) UsePasswordFile(p WebPassword, path string) (replaced bool, err error) {
	defer a.lockAuth()()
	a.passwordFile = true
	cfg, ok := a.loadAuth()
	if !ok || !p.matches(cfg.PasswordHash) {
		hash, err := p.Hash()
		if err != nil {
			return false, err
		}
		replaced = ok
		cfg = AuthConfig{PasswordHash: hash}
	}
	cfg.PasswordFile = path
	return replaced, writeWebPassword(a.files, cfg)
}

// SetWebPassword replaces the web UI password in dataDir and ends every
// session. A running serve follows at once. When serve last took the password
// from a file, it returns the path, since the next start does so again.
func SetWebPassword(dataDir string, p WebPassword) (passwordFile string, err error) {
	if err := CheckServeUser(dataDir); err != nil {
		return "", err
	}
	hash, err := p.Hash()
	if err != nil {
		return "", err
	}
	a := &API{files: NewFileStore(dataDir)}
	unlock, err := a.files.Lock(authLockFile)
	if err != nil {
		return "", err
	}
	defer unlock()
	old, _ := a.loadAuth()
	return old.PasswordFile, writeWebPassword(a.files, AuthConfig{PasswordHash: hash, PasswordFile: old.PasswordFile})
}

func writeWebPassword(files *FileStore, cfg AuthConfig) error {
	if err := files.WriteJSON(authFile, cfg); err != nil {
		return err
	}
	return files.Delete(setupTokenFile)
}

// CheckServeUser refuses a directory serve never used, and one of another
// user, whose serve could not read the auth.json this process would write.
func CheckServeUser(dataDir string) error {
	for _, name := range []string{"mcp-config.json", ".artex.json"} {
		info, err := os.Stat(filepath.Join(dataDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if owner, ok := fileOwner(info); ok && owner != os.Geteuid() {
			return fmt.Errorf("%s belongs to uid %d: run this command as the user serve runs as", filepath.Join(dataDir, name), owner)
		}
		return nil
	}
	return fmt.Errorf("%s holds no engagement; pass --data with the directory serve uses", dataDir)
}
