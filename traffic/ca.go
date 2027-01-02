package traffic

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

// The MITM CA files under the traffic directory's _ca, in go-mitmproxy's format.
const (
	caKeyName  = "mitmproxy-ca.pem"
	caCertName = "mitmproxy-ca-cert.pem"
)

// CreateCA creates the MITM CA under dir/_ca unless its key already exists, and
// returns the path of the certificate clients trust. With an existing key it
// only repairs the certificate. It leaves a key that it cannot read to serve's
// loadCA, which checks and restricts it.
func CreateCA(dir string) (string, error) {
	ca, err := openCADir(dir)
	if err != nil {
		return "", err
	}
	defer ca.Close()
	certPath := filepath.Join(dir, "_ca", caCertName)
	if _, err := ca.Lstat(caKeyName); err == nil {
		data, _, err := readCAKey(ca)
		if err != nil {
			return certPath, nil //nolint:nilerr // serve reports it
		}
		c, err := parseCA(data)
		if err != nil {
			return certPath, nil //nolint:nilerr // serve reports it
		}
		return certPath, ensureCert(ca, c)
	}
	if _, err := ensureCA(ca); err != nil {
		return "", err
	}
	return certPath, nil
}

// loadCA creates the CA if needed and loads it for go-mitmproxy, which never gets
// the _ca path: its own loader creates the files with os.Create (0666 less the
// umask) and follows symlinks and hard links.
func loadCA(dir string) (cert.CA, error) {
	ca, err := openCADir(dir)
	if err != nil {
		return nil, err
	}
	defer ca.Close()
	c, err := ensureCA(ca)
	if err != nil {
		return nil, err
	}
	return &mitmCA{ca: c, certs: make(map[string]*tls.Certificate)}, nil
}

// openCADir creates dir/_ca if missing and opens it as a root, refusing a dir or
// _ca that is a symlink: os.OpenRoot would follow it.
func openCADir(dir string) (*os.Root, error) {
	if err := checkCADirs(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o755); err != nil {
		return nil, err
	}
	want, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	root, err := openCheckedRoot(dir, want, func() (*os.Root, error) { return os.OpenRoot(dir) })
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if want, err = root.Lstat("_ca"); err != nil {
		return nil, err
	}
	return openCheckedRoot(filepath.Join(dir, "_ca"), want, func() (*os.Root, error) { return root.OpenRoot("_ca") })
}

// checkCADirs refuses a dir or dir/_ca that exists but is a symlink or not a
// directory, before anything is created through it.
func checkCADirs(dir string) error {
	for _, d := range []string{dir, filepath.Join(dir, "_ca")} {
		fi, err := os.Lstat(d)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := realDir(d, fi); err != nil {
			return err
		}
	}
	return nil
}

func realDir(shown string, fi os.FileInfo) error {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", shown)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory (%s)", shown, fi.Mode().Type())
	}
	return nil
}

// openCheckedRoot opens a root and makes sure it is the directory want described.
func openCheckedRoot(shown string, want os.FileInfo, open func() (*os.Root, error)) (*os.Root, error) {
	if err := realDir(shown, want); err != nil {
		return nil, err
	}
	root, err := open()
	if err != nil {
		return nil, err
	}
	got, err := root.Stat(".")
	if err == nil && !os.SameFile(want, got) {
		err = fmt.Errorf("%s changed while it was opened", shown)
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

// ensureCA creates the key under ca unless it exists, loads it, and writes its
// certificate if that is missing or damaged. The key is written under a temporary name and linked
// into place, so a crash never leaves a partial key and of two concurrent first
// starts the one that links second uses the other's key. A certificate without
// its key is refused rather than left beside a new key it does not match.
func ensureCA(ca *os.Root) (*cert.SelfSignCA, error) {
	_, certErr := ca.Lstat(caCertName)
	if _, err := ca.Lstat(caKeyName); errors.Is(err, fs.ErrNotExist) {
		if certErr == nil {
			return nil, fmt.Errorf("%s exists without %s: remove it, or restore the key", caCertName, caKeyName)
		}
		if err := createKey(ca); err != nil {
			return nil, fmt.Errorf("write CA key: %w", err)
		}
	} else if err != nil {
		return nil, err
	}
	if err := cleanKeyTemps(ca); err != nil {
		return nil, err
	}
	data, fi, err := readCAKey(ca)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 && restrictModes {
		if err := replaceFile(ca, caKeyName, data, 0o600, fi); err != nil {
			return nil, fmt.Errorf("restrict the MITM CA key: %w", err)
		}
	}
	c, err := parseCA(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", caKeyName, err)
	}
	if err := ensureCert(ca, c); err != nil {
		return nil, err
	}
	return c, nil
}

// ensureCert writes the certificate of c, which its key file holds, if the
// certificate file is missing or holds none for that key. Anything but a regular
// file is left alone.
func ensureCert(ca *os.Root, c *cert.SelfSignCA) error {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.RootCert.Raw})
	fi, err := ca.Lstat(caCertName)
	if errors.Is(err, fs.ErrNotExist) {
		if err := replaceFile(ca, caCertName, certPEM, 0o644, nil); err != nil {
			return fmt.Errorf("write CA cert: %w", err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	if !c.PublicKey.Equal(c.RootCert.PublicKey) {
		slog.Error("the proxy CA key file holds the certificate of another key, so https through the recording proxy fails", "path", filepath.Join(ca.Name(), caKeyName))
		return nil
	}
	was := certProblem(ca, c)
	if was == "" {
		return nil
	}
	path := filepath.Join(ca.Name(), caCertName)
	if err := replaceFile(ca, caCertName, certPEM, 0o644, nil); err != nil {
		// Clients that already trust the CA still work without the file.
		slog.Error("the proxy CA certificate does not match its key and could not be written again", "path", path, "was", was, "err", err)
		return nil
	}
	slog.Warn("the proxy CA certificate did not match its key and was written again from the key file", "path", path, "was", was)
	return nil
}

// certProblem says what is wrong with the certificate file, or "" if one of its
// certificates has the name and the public key of c. The file may hold others
// too, such as the issuer of c, and the one for c need not be the same as in the
// key file: a user may have renewed it with the same key.
func certProblem(ca *os.Root, c *cert.SelfSignCA) string {
	data, err := ca.ReadFile(caCertName)
	if err != nil {
		return "unreadable"
	}
	was := "no complete certificate"
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if c.PublicKey.Equal(crt.PublicKey) && bytes.Equal(crt.RawSubject, c.RootCert.RawSubject) {
			return ""
		}
		was = "the certificate of another key"
	}
	return was
}

func createKey(ca *os.Root) error {
	key, certPEM, err := newCA()
	if err != nil {
		return err
	}
	tmp, err := tempName()
	if err != nil {
		return err
	}
	if err := createFile(ca, tmp, append(key, certPEM...), 0o600, nil); err != nil {
		return err
	}
	err = ca.Link(tmp, caKeyName)
	_ = ca.Remove(tmp)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

// staleTempAge is how old a single-link key temp must be before it counts as a
// crash leftover rather than another start's key still being written.
const staleTempAge = time.Minute

// cleanKeyTemps removes temps a crash left behind: one still hard-linked to the
// key, which the key's single-link check would refuse forever, and one never
// linked or renamed. Any other hard link to the key is left for readCAKey to refuse.
func cleanKeyTemps(ca *os.Root) error {
	entries, err := fs.ReadDir(ca.FS(), ".")
	if err != nil {
		return err
	}
	key, err := ca.Lstat(caKeyName)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "."+caKeyName+".") || !strings.HasSuffix(name, ".tmp") {
			continue
		}
		fi, err := ca.Lstat(name)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if os.SameFile(key, fi) || (linkCount(fi) == 1 && time.Since(fi.ModTime()) > staleTempAge) {
			if err := ca.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func tempName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "." + caKeyName + "." + hex.EncodeToString(b[:]) + ".tmp", nil
}

// createFile creates ca/name at perm, owned like owner when it is not nil, and
// writes data to it. O_EXCL fails on any existing name, symlinks included, so
// the only file written is the new one.
func createFile(ca *os.Root, name string, data []byte, perm os.FileMode, owner os.FileInfo) error {
	f, err := ca.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, perm)
	if err != nil {
		return err
	}
	err = f.Chmod(perm) // the umask may have masked bits off perm
	if err == nil && owner != nil {
		err = keepOwner(f, owner)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = ca.Remove(name)
	}
	return err
}

// readCAKey reads the key through a descriptor that must be the regular,
// single-link file the name pointed at, and returns what that file is. ensureCA
// replaces a key with group or other access, left by a version that let
// go-mitmproxy write it, by an owner-only copy renamed over its name: a chmod in
// place could reach another file through a hard link whose other name is unlinked
// mid-check.
func readCAKey(ca *os.Root) ([]byte, os.FileInfo, error) {
	want, err := ca.Lstat(caKeyName)
	if err != nil {
		return nil, nil, err
	}
	if err := checkKeyFile(want); err != nil {
		return nil, nil, err
	}
	f, err := ca.OpenFile(caKeyName, os.O_RDONLY|noFollow|nonBlock, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(want, fi) {
		return nil, nil, fmt.Errorf("%s changed while it was opened", caKeyName)
	}
	if err := checkKeyFile(fi); err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	return data, fi, nil
}

// replaceFile writes data to a temporary file and renames it over ca/name, so a
// crash leaves the old file or the whole new one.
func replaceFile(ca *os.Root, name string, data []byte, perm os.FileMode, owner os.FileInfo) error {
	tmp, err := tempName()
	if err != nil {
		return err
	}
	if err := createFile(ca, tmp, data, perm, owner); err != nil {
		return err
	}
	if err := ca.Rename(tmp, name); err != nil {
		_ = ca.Remove(tmp)
		return err
	}
	return nil
}

func newCA() (keyPEM, certPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() / 100000),
		Subject: pkix.Name{
			CommonName:   "artex CA",
			Organization: []string{"artex"},
		},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal CA key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// parseCA reads a key file as go-mitmproxy does: an RSA key (PKCS#8 or PKCS#1),
// then the certificate.
func parseCA(data []byte) (*cert.SelfSignCA, error) {
	keyBlock, rest := pem.Decode(data)
	if keyBlock == nil {
		return nil, errors.New("no private key")
	}
	certBlock, _ := pem.Decode(rest)
	if certBlock == nil {
		return nil, errors.New("no certificate")
	}
	var key *rsa.PrivateKey
	k, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		if key, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err != nil {
			return nil, err
		}
	} else if key, _ = k.(*rsa.PrivateKey); key == nil {
		return nil, errors.New("not an RSA private key")
	}
	crt, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return &cert.SelfSignCA{PrivateKey: *key, RootCert: *crt}, nil
}

// maxHostCerts bounds the host certificates mitmCA keeps, as go-mitmproxy's own
// cache of 100 does.
const maxHostCerts = 100

// mitmCA signs host certificates with the loaded CA. cert.SelfSignCA's own cache
// is set up only by its constructors, which read or create the files by path.
type mitmCA struct {
	ca    *cert.SelfSignCA
	mu    sync.Mutex
	certs map[string]*tls.Certificate
}

func (m *mitmCA) GetRootCA() *x509.Certificate { return &m.ca.RootCert }

func (m *mitmCA) GetCert(host string) (*tls.Certificate, error) {
	m.mu.Lock()
	c := m.certs[host]
	m.mu.Unlock()
	if c != nil {
		return c, nil
	}
	c, err := m.ca.DummyCert(host)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if len(m.certs) >= maxHostCerts {
		clear(m.certs)
	}
	m.certs[host] = c
	m.mu.Unlock()
	return c, nil
}
