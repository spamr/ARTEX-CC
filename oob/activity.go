package oob

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// maxActivityNames is how many names an activity entry lists, and
// maxActivityLabel how many bytes of each one's label.
const (
	maxActivityNames = 20
	maxActivityLabel = 200
)

// ActivityLog is where ActivityOnFetch writes; *store.Store satisfies it.
type ActivityLog interface {
	LogTaskActivity(ctx context.Context, taskID int64, entry tools.ActivityEntry) error
}

// ActivityOnFetch returns a ListenerConfig.OnFetch callback that logs what a
// fetch stored as one activity entry. The log is never pruned, so an entry per
// callback would let a target fill it.
func ActivityOnFetch(log ActivityLog) func(context.Context, int64, []tools.OOBInteraction) {
	return func(ctx context.Context, taskID int64, stored []tools.OOBInteraction) {
		if err := log.LogTaskActivity(ctx, taskID, activityEntry(stored)); err != nil {
			slog.Warn("could not record out-of-band callbacks in the activity log", "task_id", taskID, "err", err)
		}
	}
}

// protocolCounts counts callbacks by protocol.
type protocolCounts struct{ dns, http, smtp, other int }

func (c *protocolCounts) add(protocol string) {
	switch protocol {
	case "dns":
		c.dns++
	case "http", "https":
		c.http++
	case "smtp":
		c.smtp++
	default:
		c.other++
	}
}

func (c *protocolCounts) String() string {
	var parts []string
	for _, p := range []struct {
		n    int
		name string
	}{{c.dns, "DNS"}, {c.http, "HTTP"}, {c.smtp, "SMTP"}, {c.other, "other"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", p.n, p.name))
		}
	}
	return strings.Join(parts, ", ")
}

// activityEntry sums up callbacks by the name they were sent to. It holds only
// what oob_url minted, the agent's label and counts, never what a sender wrote:
// the web UI and list_activity show it as the engagement's own words.
func activityEntry(stored []tools.OOBInteraction) tools.ActivityEntry {
	var total protocolCounts
	var names, labels []string
	byName := map[string]*protocolCounts{}
	for _, in := range stored {
		c := byName[in.Subdomain]
		if c == nil {
			c = &protocolCounts{}
			byName[in.Subdomain] = c
			// On one line, so that a label cannot pass for another name's.
			names, labels = append(names, in.Subdomain), append(labels, clip(strings.Join(strings.Fields(in.Label), " "), maxActivityLabel))
		}
		c.add(in.Protocol)
		total.add(in.Protocol)
	}
	to := fmt.Sprintf("%d names", len(names))
	if len(names) == 1 {
		if to = labels[0]; to == "" {
			to = names[0]
		}
	}
	plural := "s"
	if len(stored) == 1 {
		plural = ""
	}
	var detail strings.Builder
	for i, name := range names {
		if i == maxActivityNames {
			fmt.Fprintf(&detail, "and %d more names\n", len(names)-i)
			break
		}
		fmt.Fprintf(&detail, "%s: %s", name, byName[name])
		if labels[i] != "" {
			fmt.Fprintf(&detail, " (%s)", labels[i])
		}
		detail.WriteByte('\n')
	}
	return tools.ActivityEntry{
		Kind:    "callback",
		Tool:    "oob_interactions",
		Summary: fmt.Sprintf("%d out-of-band callback%s to %s (%s)", len(stored), plural, to, &total),
		Detail:  strings.TrimSuffix(detail.String(), "\n"),
	}
}
