package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

type wrapupStore struct {
	tools.Store
	mu    sync.Mutex
	level string
	row   *tools.WrapupRow
	err   error
	reads int
}

func (s *wrapupStore) GetWrapup(ctx context.Context, _ int64) (*tools.WrapupRows, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.err != nil {
		return nil, s.err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.row != nil {
		return &tools.WrapupRows{Now: time.Now(), Rows: []tools.WrapupRow{*s.row}}, nil
	}
	return &tools.WrapupRows{Now: time.Now(), Rows: []tools.WrapupRow{{Window: tools.WindowManual, Level: s.level, Reason: "near"}}}, nil
}

func (s *wrapupStore) fail(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *wrapupStore) set(level string) {
	s.mu.Lock()
	s.level = level
	s.mu.Unlock()
}

func (s *wrapupStore) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func resultTexts(t *testing.T, res *mcp.CallToolResult) []string {
	t.Helper()
	var out []string
	for _, c := range res.Content {
		tc, ok := c.(mcp.TextContent)
		if !ok {
			t.Fatalf("content %T is not text", c)
		}
		out = append(out, tc.Text)
	}
	return out
}

func TestHandlerAppendsWrapupNotice(t *testing.T) {
	t.Parallel()
	st := &wrapupStore{level: tools.WrapupNone}
	cache := newWrapupCache(st, func() int64 { return 1 })
	clock := time.Now()
	cache.now = func() time.Time { return clock }
	ok := makeHandlerWithNotifier(tools.Tool{Name: "ping", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "pong"}, nil
	}}, nil, cache, nil)
	fail := makeHandlerWithNotifier(tools.Tool{Name: "boom", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "bad input", IsError: true}, nil
	}}, nil, cache, nil)
	noted := makeHandlerWithNotifier(tools.Tool{Name: "list", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "[]", Note: tools.BlockDataNote}, nil
	}}, nil, cache, nil)
	call := func(h server.ToolHandlerFunc) *mcp.CallToolResult {
		res, err := h(context.Background(), mcp.CallToolRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	if got := resultTexts(t, call(ok)); len(got) != 1 || got[0] != "pong" {
		t.Fatalf("at none: %q", got)
	}
	for _, level := range []string{tools.WrapupSoft, tools.WrapupHard} {
		st.set(level)
		clock = clock.Add(wrapupTTL)
		got := resultTexts(t, call(ok))
		if len(got) != 2 || got[0] != "pong" || got[1] != tools.WrapupNotice(level) {
			t.Errorf("at %s: %q", level, got)
		}
		if got := resultTexts(t, call(noted)); len(got) != 3 || got[1] != tools.BlockDataNote || got[2] != tools.WrapupNotice(level) {
			t.Errorf("result with a note at %s: %q", level, got)
		}
		res := call(fail)
		if got := resultTexts(t, res); !res.IsError || len(got) != 2 || got[1] != tools.WrapupNotice(level) {
			t.Errorf("error result at %s: %q", level, got)
		}
	}
	st.set(tools.WrapupNone)
	clock = clock.Add(wrapupTTL)
	if got := resultTexts(t, call(ok)); len(got) != 1 {
		t.Errorf("after clear: %q", got)
	}
}

func TestHandlerWithoutEngagementAddsNoNotice(t *testing.T) {
	t.Parallel()
	h := makeHandlerWithNotifier(tools.Tool{Name: "ping", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "pong"}, nil
	}}, nil, nil, nil)
	res, err := h(context.Background(), mcp.CallToolRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := resultTexts(t, res); len(got) != 1 {
		t.Errorf("no cache: %q", got)
	}
}

func TestWrapupCacheRefreshesAfterTTL(t *testing.T) {
	t.Parallel()
	st := &wrapupStore{level: tools.WrapupNone}
	explorationID := int64(1)
	cache := newWrapupCache(st, func() int64 { return explorationID })
	clock := time.Now()
	cache.now = func() time.Time { return clock }
	ctx := context.Background()

	cache.current(ctx)
	st.set(tools.WrapupSoft)
	for range 5 {
		if got := cache.current(ctx).Level; got != tools.WrapupNone {
			t.Fatalf("within the TTL the cache read %s", got)
		}
	}
	if n := st.readCount(); n != 1 {
		t.Errorf("%d reads within the TTL, want 1", n)
	}
	clock = clock.Add(wrapupTTL - time.Millisecond)
	if got := cache.current(ctx).Level; got != tools.WrapupNone {
		t.Errorf("just before the TTL = %s", got)
	}
	clock = clock.Add(time.Millisecond)
	if got := cache.current(ctx).Level; got != tools.WrapupSoft {
		t.Errorf("after the TTL = %s", got)
	}

	st.set(tools.WrapupHard)
	cache.invalidate()
	if got := cache.current(ctx).Level; got != tools.WrapupHard {
		t.Errorf("after invalidate = %s", got)
	}
	reads := st.readCount()
	explorationID = 2
	cache.current(ctx)
	if st.readCount() != reads+1 {
		t.Error("switching engagement did not refetch")
	}
	explorationID = 0
	if got := cache.current(ctx).Level; got != tools.WrapupNone {
		t.Errorf("without an engagement = %s", got)
	}
}

func TestRequestWrapupShowsItsOwnNotice(t *testing.T) {
	t.Parallel()
	st := &wrapupStore{level: tools.WrapupNone}
	cache := newWrapupCache(st, func() int64 { return 1 })
	h := makeHandlerWithNotifier(tools.Tool{Name: "request_wrapup", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		st.set(tools.WrapupSoft)
		return tools.Result{Content: "{}"}, nil
	}}, nil, cache, nil)
	cache.current(context.Background())
	res, err := h(context.Background(), mcp.CallToolRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := resultTexts(t, res); len(got) != 2 {
		t.Errorf("request_wrapup result = %q, want the notice without waiting for the TTL", got)
	}
}

func TestServerAppendsNoticeOverMCP(t *testing.T) {
	t.Parallel()
	st := &wrapupStore{level: tools.WrapupHard}
	reg := tools.NewRegistry()
	reg.Register(tools.Tool{Name: "ping", Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "pong"}, nil
	}})
	srv := New(reg, WithEngagement(st, 1, 1))
	msg := srv.MCPServer().HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}`))
	resp, ok := msg.(mcp.JSONRPCResponse)
	if !ok {
		t.Fatalf("response %T", msg)
	}
	res, ok := resp.Result.(*mcp.CallToolResult)
	if !ok {
		t.Fatalf("result %T", resp.Result)
	}
	if got := resultTexts(t, res); len(got) != 2 || got[1] != tools.WrapupNotice(tools.WrapupHard) {
		t.Errorf("tools/call at hard = %q", got)
	}
}

func TestWrapupCacheDoesNotCacheReadErrors(t *testing.T) {
	t.Parallel()
	st := &wrapupStore{level: tools.WrapupSoft}
	cache := newWrapupCache(st, func() int64 { return 1 })
	clock := time.Now()
	cache.now = func() time.Time { return clock }

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := cache.current(canceled).Level; got != tools.WrapupSoft {
		t.Fatalf("a canceled request read %s, want the stored level", got)
	}

	st.fail(errors.New("db down"))
	clock = clock.Add(wrapupTTL)
	if got := cache.current(context.Background()).Level; got != tools.WrapupSoft {
		t.Errorf("a failed read = %s, want the last level kept", got)
	}
	reads := st.readCount()
	cache.current(context.Background())
	if st.readCount() != reads+1 {
		t.Error("a failed read was cached")
	}

	fresh := newWrapupCache(st, func() int64 { return 1 })
	if got := fresh.current(context.Background()).Level; got != tools.WrapupNone {
		t.Errorf("a failed first read = %s, want none", got)
	}
	st.fail(nil)
	if got := fresh.current(context.Background()).Level; got != tools.WrapupSoft {
		t.Errorf("after the database recovers = %s", got)
	}
}

func TestHandlerSaysAPauseIsNotAWrapup(t *testing.T) {
	t.Parallel()
	soon := time.Now().Add(5 * time.Minute)
	st := &wrapupStore{level: tools.WrapupHard, row: &tools.WrapupRow{Window: tools.WindowFiveHour, Level: tools.WrapupHard, Reason: "near", ResetsAt: &soon, ExpiresAt: &soon}}
	h := makeHandlerWithNotifier(tools.Tool{Name: "ping", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "pong"}, nil
	}}, nil, newWrapupCache(st, func() int64 { return 1 }), nil)
	res, err := h(context.Background(), mcp.CallToolRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := resultTexts(t, res); len(got) != 2 || !strings.HasPrefix(got[1], tools.PauseNoticeMark) {
		t.Errorf("result during a pause = %q", got)
	}
}
