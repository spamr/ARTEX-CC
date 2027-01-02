package tools

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// execEnvNames are the server variables an executor's command keeps: a chat
// agent's shell command or capture_command_output's. It is an allowlist: a
// credential under any name not listed here, such as one an operator or an
// image adds, never reaches the command. The caller sets HOME, and the proxy
// and CA variables come from ProxyEnv.
var execEnvNames = map[string]bool{
	"PATH": true, "LANG": true, "LANGUAGE": true, "TERM": true, "TZ": true, "TMPDIR": true, "SHELL": true,
	"LC_ALL": true, "LC_CTYPE": true, "LC_NUMERIC": true, "LC_TIME": true, "LC_COLLATE": true, "LC_MONETARY": true,
	"LC_MESSAGES": true, "LC_PAPER": true, "LC_NAME": true, "LC_ADDRESS": true, "LC_TELEPHONE": true,
	"LC_MEASUREMENT": true, "LC_IDENTIFICATION": true,
	"PAGER": true, "GIT_PAGER": true, "NMAP_PRIVILEGED": true,
	"CLAUDECODE": true, "CLAUDE_CODE_ENTRYPOINT": true,
}

// PythonPycachePrefix is where executors' Python reads and writes bytecode
// instead of a __pycache__ next to the source. It is root-owned, and the
// Docker image prebuilds the system modules into it; elsewhere it may not
// exist, so Python compiles them on each start, slower but still never
// reading a __pycache__ a target archive shipped.
const PythonPycachePrefix = "/usr/local/lib/artex-pycache"

// pythonSafeEnv is added to every executor command unconditionally.
// PYTHONPYCACHEPREFIX keeps Python from loading a forged .pyc an archive
// ships in __pycache__, and PYTHONDONTWRITEBYTECODE from writing any outside
// an explicit py_compile. PYTHONSAFEPATH (3.11+) keeps the current and
// script directories off sys.path, so a module an extracted archive names
// after a stdlib one is not imported in its place. PYTHONNOUSERSITE skips
// the user site, below HOME, which is in the workspace, so a .pth file
// unpacked or pip-installed there does not run at every interpreter start.
// All are defaults a command can undo, with python -E or env -u, not a
// boundary, and none stops a sourceless .pyc or a .pyc in a zip on sys.path.
var pythonSafeEnv = []string{
	"PYTHONPYCACHEPREFIX=" + PythonPycachePrefix,
	"PYTHONDONTWRITEBYTECODE=1",
	"PYTHONSAFEPATH=1",
	"PYTHONNOUSERSITE=1",
}

// ExecConfigDir holds the empty .curlrc, wgetrc, gitconfig and pip.conf
// that executors' curl, wget, git and pip read instead of the per-user ones
// in HOME, which is in the workspace. It is root-owned: serve creates it at
// start when it runs as root.
const ExecConfigDir = "/usr/local/lib/artex-exec-config"

var execConfigDir = ExecConfigDir

// execConfigFiles are the empty files PrepareExecConfigDir creates.
var execConfigFiles = []string{".curlrc", "wgetrc", "gitconfig", "pip.conf"}

// rcFileEnv points git, pip, curl and wget at the empty files in
// execConfigDir instead of the per-user ones in HOME, for those that exist.
// An existing file leaves the system gitconfig and pip.conf in effect and
// makes git config --global fail with permission denied; without it git
// and pip get /dev/null, which for pip skips the system pip.conf too. curl
// falls back to $XDG_CONFIG_HOME and $HOME when $CURL_HOME has no .curlrc,
// and wget refuses to run when WGETRC names a missing file or anything but
// a regular one, such as /dev/null, so those two are set only when their
// file is there.
//
// GIT_CONFIG_GLOBAL does not reach a repository's own .git/config, so the
// GIT_CONFIG_* variables force core.fsmonitor off, core.hooksPath to a
// nonexistent path under the root-owned execConfigDir and core.sshCommand
// back to the default ssh, neutralizing a planted repo's fsmonitor command,
// hooks and ssh command (the last runs on a fetch or pull over an ssh
// remote). core.sshCommand=ssh overrides only the config value, so an
// agent's own GIT_SSH_COMMAND and ordinary git over ssh still work.
// UV_NO_CONFIG, GEMRC and
// YARN_IGNORE_PATH skip uv's and gem's per-user config and disable yarn 1's
// yarn-path code execution. These are always set, since they name no file.
func rcFileEnv() []string {
	file := func(name, fallback string) string {
		if path := filepath.Join(execConfigDir, name); isRegularFile(path) {
			return path
		}
		return fallback
	}
	env := []string{
		"GIT_CONFIG_GLOBAL=" + file("gitconfig", "/dev/null"),
		"PIP_CONFIG_FILE=" + file("pip.conf", "/dev/null"),
	}
	if file(".curlrc", "") != "" {
		env = append(env, "CURL_HOME="+execConfigDir)
	}
	if wgetrc := file("wgetrc", ""); wgetrc != "" {
		env = append(env, "WGETRC="+wgetrc)
	}
	return append(env,
		"GIT_CONFIG_COUNT=3",
		"GIT_CONFIG_KEY_0=core.fsmonitor", "GIT_CONFIG_VALUE_0=false",
		"GIT_CONFIG_KEY_1=core.hooksPath", "GIT_CONFIG_VALUE_1="+filepath.Join(execConfigDir, "no-hooks"),
		"GIT_CONFIG_KEY_2=core.sshCommand", "GIT_CONFIG_VALUE_2=ssh",
		"UV_NO_CONFIG=1",
		"GEMRC=/dev/null",
		"YARN_IGNORE_PATH=1",
	)
}

func isRegularFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// PrepareExecConfigDir creates dir, normally ExecConfigDir, with the empty
// execConfigFiles, which every user can read and only the caller can write.
func PrepareExecConfigDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Chmod(".", 0o755); err != nil {
		return err
	}
	for _, name := range execConfigFiles {
		if err := root.WriteFile(name, nil, 0o644); err != nil {
			return err
		}
		if err := root.Chmod(name, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// WorkspaceHomeEnv keeps curl, wget, git and pip off the per-user
// config files in HOME, and git off a planted repo's fsmonitor command,
// hooks and ssh command, for commands whose HOME is a workspace the executor
// can write to:
// the chat shell, and capture_command_output when it drops to an executor
// uid. It also skips uv's and gem's per-user config and yarn 1's yarn-path.
// Commands that run with the operator's own HOME don't get it, so the
// operator's ~/.gitconfig and pip.conf still apply.
//
// Residuals no environment variable closes: npm reads ./.npmrc, which in
// the starting directory is the workspace ~/.npmrc; ssh started by git over
// ssh or ansible reads a planted ~/.ssh/config when ARTEX_EXEC_ACCOUNTS=1
// puts the executor's home in the workspace; and git url.insteadOf and
// yarn's rc registry cannot be cleared this way. ARTEX_EXEC_EGRESS=scope
// blocks only direct connections, not HTTP egress recorded through the
// proxy, so a redirected fetch still goes out.
func WorkspaceHomeEnv() []string {
	return rcFileEnv()
}

// ExecEnv is the environment an executor's command runs with, but for
// HOME and WorkspaceHomeEnv: the allowlisted variables of environ, then
// extra and the Python hardening variables.
func ExecEnv(environ, extra []string) []string {
	out := make([]string, 0, len(environ)+len(extra)+len(pythonSafeEnv))
	for _, kv := range environ {
		if name, _, ok := strings.Cut(kv, "="); ok && execEnvNames[name] {
			out = append(out, kv)
		}
	}
	out = append(out, extra...)
	return append(out, pythonSafeEnv...)
}

// UnprivilegedEnv drops NMAP_PRIVILEGED from env, for commands run with
// no_new_privs, which never get nmap's CAP_NET_RAW: nmap then defaults to
// the scans an unprivileged user can run instead of failing on raw ones.
func UnprivilegedEnv(env []string) []string {
	return slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "NMAP_PRIVILEGED=") })
}

const (
	proxyCAFile   = "runner-proxy-ca.pem"
	proxyCABundle = "runner-proxy-ca-bundle.pem"
)

// ProxyEnv routes executors' commands through the recording proxy at
// proxyURL. It writes the proxy's CA, caCert, to dir, along with a bundle
// of it and the system's CAs so HTTPS through the proxy verifies, both
// readable by executors, and returns the proxy and CA variables.
func ProxyEnv(dir, proxyURL, caCert string) ([]string, error) {
	ca, err := os.ReadFile(caCert) //nolint:gosec // the recording proxy's own CA certificate
	if err != nil {
		return nil, fmt.Errorf("read the proxy CA: %w", err)
	}
	caPath := filepath.Join(dir, proxyCAFile)
	if err := writeIfChanged(caPath, ca); err != nil {
		return nil, err
	}
	bundle := append([]byte(nil), ca...)
	for _, sys := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"} {
		if b, err := os.ReadFile(sys); err == nil { //nolint:gosec // fixed system paths
			bundle = append(append(bundle, '\n'), b...)
			break
		}
	}
	bundlePath := filepath.Join(dir, proxyCABundle)
	if err := writeIfChanged(bundlePath, bundle); err != nil {
		return nil, err
	}
	var env []string
	for _, name := range proxyURLNames {
		env = append(env, name+"="+proxyURL)
	}
	env = append(env, "NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1", "NODE_USE_ENV_PROXY=1")
	for _, name := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO"} {
		env = append(env, name+"="+bundlePath)
	}
	return append(env, "NODE_EXTRA_CA_CERTS="+caPath), nil
}

// writeIfChanged leaves a file that already holds data alone: commands may be
// reading it, and a full disk would cut it under them.
func writeIfChanged(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) { //nolint:gosec // a fixed name in the data dir
		return nil
	}
	return os.WriteFile(path, data, 0o644) //nolint:gosec // a CA certificate is public; executors must read it
}

var proxyURLNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"}

// WithProxyURL is env, from ProxyEnv, with its proxy URL replaced by
// proxyURL, such as one carrying another client's tag.
func WithProxyURL(env []string, proxyURL string) []string {
	out := make([]string, len(env))
	for i, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(proxyURLNames, name) {
			kv = name + "=" + proxyURL
		}
		out[i] = kv
	}
	return out
}
