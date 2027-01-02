package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/mark3labs/mcp-go/mcp"
)

// displayMaxBody is above the redaction default because whole tool results,
// such as export_engagement, can pass 1 MiB, and a result over the limit is
// withheld rather than shown unmasked.
const displayMaxBody = 64 << 20

// credentialTools hand stored credentials to agents on purpose, so their
// results are never masked.
var credentialTools = map[string]bool{
	"list_task_credentials": true,
	"save_task_credential":  true,
}

// WithMaskCredentials returns an Option that masks stored passwords in tool
// results and the artex://engagement resource (ARTEX_MCP_MASK_CREDENTIALS).
func WithMaskCredentials(on bool) Option {
	return func(s *Server) { s.maskCreds = on }
}

// maskedEngagements is called before a tool runs, and the function it returns
// after. That returns the engagements whose passwords the result may hold: the
// one the tool is bound to, or for a tool that follows the active engagement
// every one active at some point of the call, since switch_engagement can
// change it before or after the tool looks. switch_engagement itself is such a
// tool, so its result is masked for the engagements it left and entered.
func (s *Server) maskedEngagements(boundTo int64) func() []int64 {
	if boundTo > 0 {
		return func() []int64 { return []int64{boundTo} }
	}
	s.engMu.RLock()
	defer s.engMu.RUnlock()
	start := len(s.switched) - 1
	return func() []int64 {
		s.engMu.RLock()
		defer s.engMu.RUnlock()
		return slices.Compact(slices.Sorted(slices.Values(s.switched[start:])))
	}
}

// maskCredentials masks, in every text block of res, each stored password of
// engagements taskIDs, and of the one req names in task_id, that
// redact.Distinctive accepts, wherever it appears as a whole token. The
// credential tools and the password fields of export_engagement's credential
// records are left as they are. When the passwords cannot be listed the result
// is withheld, and the message says whether the call completed. It is withheld
// too when ctx ends first.
func (s *Server) maskCredentials(ctx context.Context, req mcp.CallToolRequest, taskIDs []int64, tool string, res *mcp.CallToolResult) *mcp.CallToolResult {
	if !s.maskCreds || res == nil || credentialTools[tool] {
		return res
	}
	args, _ := json.Marshal(req.GetRawArguments())
	if named := tools.TaskIDArg(args); !slices.Contains(taskIDs, named) {
		taskIDs = append(taskIDs, named)
	}
	e, err := s.credentialMasker(ctx, taskIDs, tool)
	if err != nil {
		slog.Warn("tool result withheld: stored passwords could not be listed to mask them", "tool", tool, "err", err)
		outcome := "The call itself completed and what it did stands: do not repeat one that records, sends or runs something, and read its result again later."
		if res.IsError {
			outcome = "The call itself failed, and its error is withheld too. It may have done part of its work first: check before you repeat one that records, sends or runs something."
		}
		return mcp.NewToolResultError(redact.SkippedMarker + " tool result withheld: ARTEX_MCP_MASK_CREDENTIALS is on and the stored passwords could not be listed to mask them. " + outcome)
	}
	if e == nil {
		return res
	}
	for i, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			tc.Text = maskText(e, tc.Text)
			res.Content[i] = tc
		}
	}
	if ctx.Err() != nil {
		return mcp.NewToolResultError(redact.SkippedMarker + " tool result withheld: the request ended before the stored passwords in it were masked")
	}
	return res
}

// maskResourceText masks a resource's text as maskCredentials masks a tool
// result, and fails when the passwords cannot be listed.
func (s *Server) maskResourceText(ctx context.Context, taskID int64, text string) (string, error) {
	if !s.maskCreds {
		return text, nil
	}
	e, err := s.credentialMasker(ctx, []int64{taskID}, "")
	if err != nil {
		slog.Warn("resource withheld: stored passwords could not be listed to mask them", "err", err)
		return "", errors.New(redact.SkippedMarker + " resource withheld: ARTEX_MCP_MASK_CREDENTIALS is on and the stored passwords could not be listed to mask them")
	}
	if e == nil {
		return text, nil
	}
	text = maskText(e, text)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return text, nil
}

// credentialMasker returns nil when there is nothing to mask.
func (s *Server) credentialMasker(ctx context.Context, taskIDs []int64, tool string) (*redact.Engine, error) {
	if s.store == nil {
		return nil, nil
	}
	var passwords []string
	unreadable := 0
	for _, id := range taskIDs {
		if id <= 0 {
			continue
		}
		p, n, err := s.store.CredentialPasswords(ctx, id)
		if err != nil {
			return nil, err
		}
		passwords = append(passwords, p...)
		unreadable += n
	}
	if unreadable > 0 && !s.unreadableSeen.Swap(true) {
		slog.Warn("stored passwords that cannot be decrypted are not masked in tool results", "count", unreadable)
	}
	var values []string
	for _, p := range passwords {
		if redact.Distinctive(p) {
			values = append(values, p)
			values = append(values, jsonEscaped(p)...)
		}
	}
	if len(values) == 0 {
		return nil, nil
	}
	in := []string{string(redact.LocBody), string(redact.LocJSON)}
	rules := []redact.Rule{{ID: "display.credentials", In: in, Values: values, Type: "credential"}}
	if tool == "export_engagement" {
		rules = append(rules, redact.Rule{
			ID:        "display.export_credentials",
			Allow:     true,
			In:        []string{string(redact.LocJSON)},
			JSONPaths: []string{"credentials[*].password"},
		})
	}
	e, err := redact.Compile(rules, redact.Options{MaxBodySize: displayMaxBody, Cuts: cutPlaces})
	if err != nil {
		return nil, err
	}
	return e.WithContext(ctx), nil
}

// cutPlaces finds the marks that tools leave where they cut a text short:
// "... [truncated, 9 bytes total]", "…[truncated]", and "…" at the end. A cut
// can leave part of a character before the mark.
func cutPlaces(text string) []int {
	var out []int
	add := func(end int) {
		end = len(strings.TrimSuffix(text[:end], "\n"))
		for range utf8.UTFMax - 1 {
			r, size := utf8.DecodeLastRuneInString(text[:end])
			if r != utf8.RuneError {
				break
			}
			end -= size
		}
		out = append(out, end)
	}
	const mark = "[truncated"
	for i := strings.Index(text, mark); i >= 0; {
		for _, dots := range []string{"... ", "…"} {
			if strings.HasSuffix(text[:i], dots) {
				add(i - len(dots))
			}
		}
		next := strings.Index(text[i+len(mark):], mark)
		if next < 0 {
			break
		}
		i += len(mark) + next
	}
	if strings.HasSuffix(text, "…") {
		add(len(text) - len("…"))
	}
	return out
}

// maskText masks framed target data apart from its frame, which would hide
// that it is JSON or ends in a cut.
func maskText(e *redact.Engine, text string) string {
	if head, content, tail, ok := tools.SplitTargetData(text); ok {
		return maskPart(e, head) + maskPart(e, content) + maskPart(e, tail)
	}
	return maskPart(e, text)
}

func maskPart(e *redact.Engine, text string) string {
	if t := strings.TrimSpace(text); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		if json.Valid([]byte(t)) {
			out, _ := e.JSON([]byte(text))
			return string(out)
		}
	}
	out, _ := e.Text(text)
	return out
}

// jsonEscaped returns the forms p takes inside a JSON string that differ from
// p: with and without HTML escaping, with non-ASCII text as \u escapes in
// either hex case, and with / as \/. Tools embed JSON in text results
// (start_intent) and traffic bodies hold JSON-encoded strings, where a
// password such as P<ss&w0rd appears only escaped.
func jsonEscaped(p string) []string {
	var out []string
	for _, html := range []bool{true, false} {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(html)
		if enc.Encode(p) != nil {
			continue
		}
		s := strings.TrimSuffix(b.String(), "\n")
		s = s[1 : len(s)-1]
		if s != p && (len(out) == 0 || out[0] != s) {
			out = append(out, s)
		}
		for _, format := range []string{`\u%04x`, `\u%04X`} {
			if a := asciiEscaped(s, format); a != s && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	for _, s := range append([]string{p}, out...) {
		if strings.Contains(s, "/") {
			out = append(out, strings.ReplaceAll(s, "/", `\/`))
		}
	}
	return out
}

func asciiEscaped(s, format string) string {
	var b strings.Builder
	for _, r := range s {
		if r < utf8.RuneSelf {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, format, u)
		}
	}
	return b.String()
}
