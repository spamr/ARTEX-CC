package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/httpserver"
)

// Every HTTP listener has to come from internal/httpserver, whose limits a
// plain http.Server does not have.
func TestListenersLimitClients(t *testing.T) {
	if args := strings.Fields(os.Getenv("ARTEX_TEST_LISTENER_ARGS")); len(args) > 0 {
		httpserver.ShortenWriteWait(2 * time.Second)
		switch args[0] {
		case "init":
			cmdInit(args[1:])
		case "serve":
			cmdServe(args[1:])
		case "claude-login-server":
			cmdClaudeLoginServer(args[1:])
		}
		os.Exit(0)
	}
	for name, args := range map[string]string{
		"serve --web":         "serve --web --no-plugins",
		"serve":               "serve --no-plugins",
		"claude-login-server": "claude-login-server",
	} {
		t.Run(name, func(t *testing.T) {
			env := os.Environ()
			dir := t.TempDir()
			if strings.HasPrefix(args, "serve") {
				env = append(env, "ARTEX_PG="+testPGDSN(t))
				if out, err := listenerCommand(env, "init --goal limits --data "+dir).CombinedOutput(); err != nil {
					t.Fatalf("init: %v: %s", err, out)
				}
			}
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			ln.Close()
			network, listen := "tcp", " --listen "+addr
			if args == "claude-login-server" {
				dir, err = os.MkdirTemp("", "artex") //nolint:usetesting // t.TempDir can be too long for a socket.
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck
				network, addr, listen = "unix", filepath.Join(dir, api.ClaudeLoginSocketFile), ""
			}
			cmd := listenerCommand(env, args+listen+" --data "+dir)
			var stderr syncBuffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				if t.Failed() {
					t.Log(stderr.String())
				}
			})
			// Wait for the line each listener writes after net.Listen, not for
			// anything that answers on the port, which can be a listener of another test.
			ready := "msg=serving addr=" + addr
			if args == "claude-login-server" {
				ready = "claude-login serving socket=" + addr
			} else if !strings.Contains(args, "--web") {
				ready = `msg="http listener started" addr=` + addr
			}
			var conn net.Conn
			for begin := time.Now(); ; time.Sleep(10 * time.Millisecond) {
				out := stderr.String()
				if strings.Contains(out, ready) {
					if conn, err = net.Dial(network, addr); err == nil {
						break
					}
				}
				if time.Since(begin) > 30*time.Second {
					t.Fatalf("listener did not log %q: %v\n%s", ready, err, out)
				}
			}
			defer conn.Close()

			req, _ := http.NewRequest("GET", "http://localhost/", nil)
			req.Header.Set("X-Pad", strings.Repeat("A", 80<<10))
			res, err := (&http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial(network, addr) }}}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
				t.Errorf("80 KiB of headers: %d, want %d", res.StatusCode, http.StatusRequestHeaderFieldsTooLarge)
			}

			requests := []byte(strings.Repeat("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", 1000))
			for begin := time.Now(); time.Since(begin) < 20*time.Second; {
				_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := conn.Write(requests); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
					return
				}
			}
			t.Error("a client that reads no responses kept its connection")
		})
	}
}

// Opening the database migrates it, so a serve that cannot listen must fail
// before that, or it upgrades the database of the serve that has the port.
func TestServeOnTakenPortLeavesDatabase(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	db, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var opened atomic.Bool
	go func() {
		for {
			conn, err := db.Accept()
			if err != nil {
				return
			}
			opened.Store(true)
			conn.Close()
		}
	}()
	env := append(os.Environ(), "ARTEX_PG=postgres://"+db.Addr().String()+"/artex?sslmode=disable")
	for _, args := range []string{"serve --web", "serve"} {
		opened.Store(false)
		out, err := listenerCommand(env, args+" --no-plugins --listen "+taken.Addr().String()+" --data "+t.TempDir()).CombinedOutput()
		if err == nil {
			t.Errorf("%s started on a taken port: %s", args, out)
		}
		if opened.Load() {
			t.Errorf("%s opened the database: %s", args, out)
		}
		if !strings.Contains(string(out), taken.Addr().String()) {
			t.Errorf("%s does not name the taken address: %s", args, out)
		}
	}
}

func listenerCommand(env []string, args string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestListenersLimitClients$")
	cmd.Env = append(env, "ARTEX_TEST_LISTENER_ARGS="+args)
	return cmd
}

// syncBuffer lets the test read the child's stderr while it is still writing.
// The buffer is not embedded: os/exec would use its ReadFrom, past the lock.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
