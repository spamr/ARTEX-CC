package mcpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func convertTool(t tools.Tool) mcp.Tool {
	schema, _ := json.Marshal(t.Schema)
	tool := mcp.NewToolWithRawSchema(t.Name, t.Description, schema)
	tool.Annotations.ReadOnlyHint = mcp.ToBoolPtr(t.ReadOnly)
	return tool
}

// stdioSessionID stands in for mcp-go's constant "stdio" session ID so that
// separate stdio server processes sharing one database hold distinct claims.
var stdioSessionID = "stdio-" + randomID()[:8]

func sessionKey(cs server.ClientSession) string {
	if id := cs.SessionID(); id != "stdio" {
		return id
	}
	return stdioSessionID
}

func callerSessionID(ctx context.Context) string {
	if cs := server.ClientSessionFromContext(ctx); cs != nil {
		return sessionKey(cs)
	}
	return ""
}

// makeHandlerWithNotifier runs t and, while the engagement is wrapping up,
// appends the wrap-up notice to every result, errors included, as a last
// text block. It repeats on every call because subagents share the session.
func makeHandlerWithNotifier(t tools.Tool, notifier ToolNotifier, wrapup *wrapupCache, calls *toolCallAudit) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()
		res, args, errType := runTool(ctx, t, notifier, req)
		calls.record(ctx, t, req, args, errType, start)
		if changesWrapup(t.Name) {
			wrapup.invalidate()
		}
		if w := wrapup.current(ctx); w.Active() {
			res.Content = append(res.Content, mcp.NewTextContent(w.Notice()))
		}
		return res, nil
	}
}

// runTool returns the result, the arguments as passed to the tool, and the
// error.type of a failed call ("" on success).
func runTool(ctx context.Context, t tools.Tool, notifier ToolNotifier, req mcp.CallToolRequest) (*mcp.CallToolResult, json.RawMessage, string) {
	slog.Debug("tool called", "tool", t.Name)
	ctx = tools.WithSessionID(ctx, callerSessionID(ctx))
	raw, err := json.Marshal(req.GetRawArguments())
	if err != nil {
		return mcp.NewToolResultError("invalid arguments: " + err.Error()), nil, errInvalidArguments
	}

	result, err := t.Run(ctx, json.RawMessage(raw))
	if err != nil {
		return mcp.NewToolResultError(err.Error()), raw, errGoError
	}
	if result.IsError {
		return mcp.NewToolResultError(result.Content), raw, errToolError
	}
	if notifier != nil && !t.ReadOnly {
		notifier(t.Name, raw)
	}
	res := mcp.NewToolResultText(result.Content)
	if result.Note != "" {
		res.Content = append(res.Content, mcp.NewTextContent(result.Note))
	}
	return res, raw, ""
}
