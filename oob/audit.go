package oob

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// AuditOnRecord returns a ListenerConfig.OnRecord callback that writes each
// stored callback to the target audit stream as an artex.oob record. It is a
// no-op when a is nil.
func AuditOnRecord(a tools.AuditEmitter) func(context.Context, tools.OOBInteraction, int64) {
	return func(_ context.Context, in tools.OOBInteraction, taskID int64) {
		if a == nil {
			return
		}
		if err := a.Emit(audit.StreamTarget, oobEvent(in, taskID)); err != nil {
			slog.Warn("could not record an out-of-band callback in the audit log", "err", err)
		}
	}
}

// AuditOnUnmatched returns a ListenerConfig.OnUnmatched callback that raises an
// oob.unmatched alert for a callback no minted token claimed, which is not
// stored. It is a no-op when a is nil.
func AuditOnUnmatched(a tools.AuditEmitter) func(context.Context, tools.OOBInteraction) {
	return func(_ context.Context, in tools.OOBInteraction) {
		if a == nil {
			return
		}
		if err := a.Alert(audit.StreamTarget, unmatchedAlert(in)); err != nil {
			slog.Warn("could not record the oob.unmatched alert", "err", err)
		}
	}
}

// oobEvent is the audit record for one stored callback: metadata only, never
// the attacker-controlled query name, headers or body.
func oobEvent(in tools.OOBInteraction, taskID int64) audit.Event {
	attrs := map[string]any{
		"artex.oob.protocol":       in.Protocol,
		"artex.oob.interaction_id": in.ID,
		"artex.oob.matched":        in.TokenID != 0,
	}
	if taskID > 0 {
		attrs["artex.task_id"] = taskID
	}
	if in.Subdomain != "" {
		attrs["artex.oob.subdomain"] = in.Subdomain
	}
	// A sidecar may put a hostname rather than an address in the source; only
	// an IP is recorded, never attacker-written free text.
	if net.ParseIP(in.SourceIP) != nil {
		attrs["artex.oob.source_ip"] = in.SourceIP
	}
	if in.InScopeSource != nil {
		attrs["artex.in_scope"] = *in.InScopeSource
	}
	return audit.Event{
		Name:  audit.EventOOB,
		Body:  oobBody(in),
		Attrs: attrs,
	}
}

// coarseUnmatched keys unmatched callbacks once there are too many names.
const coarseUnmatched = "other names"

func unmatchedAlert(in tools.OOBInteraction) audit.Alert {
	attrs := map[string]any{"artex.oob.protocol": in.Protocol}
	// No token gave it a Subdomain, so it is the label the server matched, when
	// it reads as one.
	sub := strings.ToLower(in.UniqueID)
	if !validSubdomain(sub) {
		sub = ""
	} else {
		attrs["artex.oob.subdomain"] = sub
	}
	if net.ParseIP(in.SourceIP) != nil {
		attrs["artex.oob.source_ip"] = in.SourceIP
	}
	return audit.Alert{
		Rule: audit.Rule{
			Name:        "oob.unmatched",
			Description: "Out-of-band callback matched no correlation token",
			Category:    "oob",
		},
		Severity: audit.AlertNotice,
		Reason:   oobBody(in) + ": matched no minted token",
		Attrs:    attrs,
		// The alert is the only trace of the callback, so one per name.
		Variant:       sub,
		CoarseVariant: coarseUnmatched,
	}
}

func oobBody(in tools.OOBInteraction) string {
	proto := in.Protocol
	if proto == "" {
		proto = "unknown"
	}
	from := in.SourceIP
	if net.ParseIP(from) == nil {
		from = "an unknown source"
	}
	return fmt.Sprintf("%s out-of-band callback from %s", proto, from)
}
