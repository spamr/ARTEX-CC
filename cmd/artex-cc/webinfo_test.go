package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
)

func TestPrintWebInfo(t *testing.T) {
	t.Setenv("ARTEX_PROXY_AUTH", "")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "proxy-auth"), []byte("artex:x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	printWebInfo(&buf, webInfo{URL: "http://localhost:9400", AuthRequired: true, SetupToken: "abc123", DataDir: dir, ProxyAddr: "localhost:8788", Container: "docker", Egress: "scope"})
	out := buf.String()
	for _, want := range []string{
		"Open:         http://localhost:9400\n",
		"http://localhost:9400/setup#token=abc123",
		"Setup token:  abc123",
		"http://localhost:9400/mcp",
		filepath.Join(dir, "mcp-config.json"),
		"Proxy:        localhost:8788  (credentials in " + filepath.Join(dir, "proxy-auth") + ")",
		"docker compose exec artex artex-cc web-info --data " + dir,
		"Egress:       scope (",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	buf.Reset()
	printWebInfo(&buf, webInfo{URL: "http://localhost:9400", DataDir: dir, Container: "podman"})
	if !strings.Contains(buf.String(), "podman compose exec artex artex-cc web-info --data "+dir) {
		t.Errorf("Podman should get a podman compose hint:\n%s", buf.String())
	}

	t.Setenv("ARTEX_PROXY_AUTH", "artex:x")
	buf.Reset()
	printWebInfo(&buf, webInfo{URL: "http://localhost:9400", DataDir: dir, ProxyAddr: "localhost:8788"})
	if !strings.Contains(buf.String(), "(credentials in "+filepath.Join(dir, "proxy-auth")+")") {
		t.Errorf("matching ARTEX_PROXY_AUTH should point at the file:\n%s", buf.String())
	}
	t.Setenv("ARTEX_PROXY_AUTH", "u:p")
	buf.Reset()
	printWebInfo(&buf, webInfo{URL: "http://localhost:9400", DataDir: dir, ProxyAddr: "localhost:8788"})
	if !strings.Contains(buf.String(), "(credentials from ARTEX_PROXY_AUTH)") {
		t.Errorf("stale proxy-auth shown over ARTEX_PROXY_AUTH:\n%s", buf.String())
	}
	t.Setenv("ARTEX_PROXY_AUTH", "")

	buf.Reset()
	printWebInfo(&buf, webInfo{URL: "http://localhost:9400", AuthRequired: true, PasswordSet: true, DataDir: dir})
	out = buf.String()
	if strings.Contains(out, "Setup token") || !strings.Contains(out, "password chosen at first login") || !strings.Contains(out, "Forgot it:    artex-cc web-password --data "+dir+"\n") {
		t.Errorf("password set:\n%s", out)
	}
	if strings.Contains(out, "Proxy:") || strings.Contains(out, "docker compose") || strings.Contains(out, "Egress:") {
		t.Errorf("unexpected proxy, docker or egress hint:\n%s", out)
	}

	buf.Reset()
	printWebInfo(&buf, webInfo{URL: "http://localhost:9400", AuthRequired: true, PasswordSet: true, PasswordFile: "/run/secrets/pw", DataDir: dir, Container: "docker"})
	out = buf.String()
	if !strings.Contains(out, "with the password in /run/secrets/pw (ARTEX_WEB_PASSWORD_FILE)") || !strings.Contains(out, "file on the host") || strings.Contains(out, "web-password") || strings.Contains(out, "etup token") {
		t.Errorf("password file:\n%s", out)
	}
}

func TestRuntimeFromMarkers(t *testing.T) {
	dir := t.TempDir()
	dockerenv := filepath.Join(dir, "dockerenv")
	containerenv := filepath.Join(dir, "containerenv")
	missing := filepath.Join(dir, "missing")
	for _, f := range []string{dockerenv, containerenv} {
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		inImage        bool
		docker, podman string
		want           string
	}{
		{true, dockerenv, missing, "docker"},
		{true, missing, containerenv, "podman"},
		{true, dockerenv, containerenv, "docker"},
		{true, missing, missing, ""},
		{false, dockerenv, missing, ""},
		{false, missing, containerenv, ""},
	} {
		if got := runtimeFromMarkers(tc.inImage, tc.docker, tc.podman); got != tc.want {
			t.Errorf("runtimeFromMarkers(%v, %q, %q) = %q, want %q", tc.inImage, tc.docker, tc.podman, got, tc.want)
		}
	}
}

func TestContainerRuntimeNeedsEnv(t *testing.T) {
	for _, v := range []string{"", "0", "false"} {
		t.Setenv("ARTEX_CONTAINER", v)
		if inImage() {
			t.Errorf("ARTEX_CONTAINER=%q: inImage() = true, want false", v)
		}
		if got := containerRuntime(); got != "" {
			t.Errorf("ARTEX_CONTAINER=%q: containerRuntime() = %q, want empty", v, got)
		}
	}
	t.Setenv("ARTEX_CONTAINER", "1")
	if !inImage() {
		t.Error("ARTEX_CONTAINER=1: inImage() = false, want true")
	}
}

func TestPublicURL(t *testing.T) {
	t.Setenv("ARTEX_PUBLIC_URL", "")
	if got := publicURL(":9400"); got != "http://localhost:9400" {
		t.Errorf("publicURL(:9400) = %q", got)
	}
	t.Setenv("ARTEX_PUBLIC_URL", "http://localhost:19400/")
	if got := publicURL(":9400"); got != "http://localhost:19400" {
		t.Errorf("publicURL with override = %q", got)
	}
}

func TestWebMCPTokenPersists(t *testing.T) {
	dir := t.TempDir()
	first, err := webMCPToken(dir, "")
	if err != nil || len(first) != 64 {
		t.Fatalf("token %q: %v", first, err)
	}
	fi, err := os.Stat(filepath.Join(dir, mcpTokenFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", fi, err)
	}
	if again, err := webMCPToken(dir, ""); err != nil || again != first {
		t.Fatalf("after restart %q: %v, want %q", again, err, first)
	}
	if got, err := webMCPToken(dir, "  operator-token \n"); err != nil || got != "operator-token" {
		t.Fatalf("ARTEX_MCP_TOKEN not preferred: %q %v", got, err)
	}
	if again, _ := webMCPToken(dir, ""); again != first {
		t.Fatal("ARTEX_MCP_TOKEN overwrote the stored token")
	}
	if err := os.Remove(filepath.Join(dir, mcpTokenFile)); err != nil {
		t.Fatal(err)
	}
	if rotated, err := webMCPToken(dir, ""); err != nil || rotated == first || len(rotated) != 64 {
		t.Fatalf("rotated %q: %v", rotated, err)
	}
	if err := os.WriteFile(filepath.Join(dir, mcpTokenFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fixed, err := webMCPToken(dir, ""); err != nil || len(fixed) != 64 {
		t.Fatalf("malformed file not replaced: %q %v", fixed, err)
	}
}

func TestWebInfoEgress(t *testing.T) {
	for _, tc := range []struct {
		name    string
		inImage bool
		mode    string
		want    string
	}{
		{"outside image, mode scope", false, "scope", ""},
		{"outside image, mode off", false, "off", ""},
		{"outside image, mode empty", false, "", ""},
		{"in image, mode scope", true, "scope", api.EgressScope},
		{"in image, mode proxy", true, "proxy", api.EgressProxy},
		{"in image, mode off", true, "off", api.EgressOff},
		{"in image, mode empty", true, "", api.EgressOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(string) string { return tc.mode }
			if got := webInfoEgress(tc.inImage, getenv); got != tc.want {
				t.Errorf("webInfoEgress(%v, %q) = %q, want %q", tc.inImage, tc.mode, got, tc.want)
			}
		})
	}
}
