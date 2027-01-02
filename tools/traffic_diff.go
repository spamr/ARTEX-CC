package tools

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

const (
	trafficDiffNote = "A comparison, not a verdict. Equal bodies can be a public page, an error or a login page, also with status 200, " +
		"and different credentials can belong to the same account or be a tracking cookie: check that credentials_differ names the login. " +
		"A login in the body, in the path or in a header, query parameter or cookie with an unusual name is not recognized, so make sure that both requests do not share one. Read both with traffic_get, and know whose data it is and who may see it, before you report a finding."
	maxDiffURL   = 2048 // characters shown of an address
	maxDiffNames = 30   // header, cookie and parameter names shown of each kind
	maxDiffName  = 256  // characters shown of one, or of a field's path
)

func makeTrafficDiff(t *traffic.Traffic) Tool {
	return Tool{
		Name:     "traffic_diff",
		Category: CategoryTraffic,
		Description: "Compare two recorded HTTP exchanges, for access control tests: the same request sent as the account that owns the data (baseline) and as another account or without a login (comparison). Sends nothing. " +
			"requests says whether the two differ only in credentials (same_except_credentials), credentials which cookies, login headers and login parameters differ, which are the same in both and where else both have the same login value, and bodies whether the responses are identical, the same JSON in another order or spacing (same_json), or different, then with the JSON fields that differ. " +
			"It shows names, not values: no cookie, header or body apart from Content-Type and Location, and addresses with their path but without their query values. Record both requests first, for example with traffic_replay and modify_headers, and read warnings, which name what can mislead. " +
			"It is a comparison, not a verdict: the same answer for two accounts is a flaw only when the data is not meant for both.",
		ReadOnly: true,
		Schema: obj(map[string]any{
			"baseline_id":   str("exchange id of the request as the account that may see the data"),
			"comparison_id": str("exchange id of the same request as another account, or without a login"),
		}, "baseline_id", "comparison_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				Baseline   string `json:"baseline_id"`
				Comparison string `json:"comparison_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			ids := []string{strings.TrimSpace(a.Baseline), strings.TrimSpace(a.Comparison)}
			if ids[0] == "" || ids[1] == "" {
				return errResult("baseline_id and comparison_id are required"), nil
			}
			if ids[0] == ids[1] {
				return errResult("baseline_id and comparison_id are the same exchange; pass two"), nil
			}
			for _, id := range ids {
				if _, err := t.Meta(id); err == nil {
					continue
				} else if !errors.Is(err, sql.ErrNoRows) {
					return errResult("read exchange: " + err.Error()), nil
				}
				if s, err := t.GetRawTCPStream(id); err == nil && s != nil {
					return errResult(fmt.Sprintf("%q is a raw TCP stream; traffic_diff compares HTTP exchanges", id)), nil
				}
				return errResult(fmt.Sprintf("exchange %q not found in captured traffic; use traffic_search to find a valid id", id)), nil
			}
			mask, err := newPageMask(ctx)
			if err != nil {
				return errResult("mask the stored passwords in it: " + err.Error()), nil
			}
			d, err := t.Diff(ctx, ids[0], ids[1])
			if err != nil {
				return errResult("compare exchanges: " + err.Error()), nil
			}
			return notedResult("baseline, comparison, request_differences, credentials_* and json_differences", diffResult(d, mask))
		},
	}
}

func diffResult(d *traffic.Diff, mask pageMask) map[string]any {
	side := func(s traffic.DiffSide) map[string]any {
		out := map[string]any{"exchange_id": s.ExchangeID, "method": mask.start(s.Method, maxDiffName), "url": mask.start(s.URL, maxDiffURL), "status": s.Status}
		if s.ContentType != "" {
			out["content_type"] = mask.start(s.ContentType, maxDiffName)
		}
		if s.Location != "" {
			out["location"] = mask.start(s.Location, maxDiffURL)
		}
		if s.BodyBytes >= 0 {
			out["body_bytes"] = s.BodyBytes
		}
		return out
	}
	warnings := diffWarnings(d)
	names := func(out map[string]any, key string, all []string) {
		if len(all) == 0 {
			return
		}
		shown := make([]string, min(len(all), maxDiffNames))
		for i := range shown {
			shown[i] = mask.start(all[i], maxDiffName)
		}
		out[key] = shown
		if len(all) > len(shown) {
			warnings = append(warnings, fmt.Sprintf("%s lists %d of %d.", key, len(shown), len(all)))
		}
	}
	out := map[string]any{
		"baseline":    side(d.Baseline),
		"comparison":  side(d.Comparison),
		"requests":    d.Requests,
		"credentials": d.Credentials,
		"bodies":      d.Bodies,
		"note":        trafficDiffNote,
	}
	names(out, "request_differences", d.RequestDiffers)
	names(out, "credentials_differ", d.CredentialsDiffer)
	names(out, "credentials_same", d.CredentialsSame)
	names(out, "credentials_shared", d.CredentialsShared)
	if d.ValuesDiffer > 0 {
		type field struct {
			Path   string `json:"path"`
			Change string `json:"change"`
			Count  int    `json:"count"`
		}
		fields := make([]field, len(d.Fields))
		for i, f := range d.Fields {
			if f.Path == "" {
				f.Path = "(whole body)"
			}
			fields[i] = field{mask.start(f.Path, maxDiffName), f.Change, f.Count}
		}
		out["json_differences"], out["json_differ_total"], out["json_same_total"] = fields, d.ValuesDiffer, d.ValuesSame
		if d.FieldsCut {
			warnings = append(warnings, fmt.Sprintf("json_differences lists the first %d fields that differ; there are more.", len(fields)))
		}
	}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out
}

// diffWarnings names what can mislead in a comparison.
func diffWarnings(d *traffic.Diff) []string {
	var w []string
	switch d.Credentials {
	case traffic.CredentialsSame:
		w = append(w, "Every login that was recognized is the same in both requests. Unless request_differences names the login, both came from the same account and this says nothing about access control between accounts.")
	case traffic.CredentialsNone:
		w = append(w, "Neither recorded request has a cookie, header or parameter that was recognized as a login. Unless the login is somewhere else, this says nothing about access control between accounts.")
	case traffic.CredentialsOnlyCompared:
		w = append(w, "Only in the comparison was a login recognized. The baseline should be the request of the account that may see the data.")
	case traffic.CredentialsDifferent:
		if len(d.CredentialsSame) > 0 {
			w = append(w, "Both requests share what credentials_same lists. If that is the login, both came from the same account.")
		}
	}
	if len(d.CredentialsShared) > 0 {
		w = append(w, "Both requests have the same login value where credentials_shared says, so they may come from the same account.")
	}
	if d.Requests == traffic.RequestsDifferent {
		w = append(w, "The requests differ in more than credentials, see request_differences, so the responses may be about different things.")
	}
	w = append(w, d.Unknown...)
	for _, s := range []traffic.DiffSide{d.Baseline, d.Comparison} {
		switch {
		case s.Status == 401 || s.Status == 403:
			w = append(w, fmt.Sprintf("Exchange %s was refused with %d. That can be access control or a login that has expired: check that this login still works on a page it may see.", s.ExchangeID, s.Status))
		case s.Status == 404 && d.Baseline.Status != d.Comparison.Status:
			w = append(w, fmt.Sprintf("Exchange %s was answered with 404, which some applications send instead of 403.", s.ExchangeID))
		case s.Status >= 300 && s.Status < 400 && s.Status != 304:
			w = append(w, fmt.Sprintf("Exchange %s was redirected (%d), often to a login page: see location.", s.ExchangeID, s.Status))
		case s.Status == 429 || s.Status >= 500:
			w = append(w, fmt.Sprintf("Exchange %s was answered with %d, which says nothing about access: send the request again.", s.ExchangeID, s.Status))
		case s.Status >= 400:
			w = append(w, fmt.Sprintf("Exchange %s was answered with %d, an error, so its body may be a message and no data.", s.ExchangeID, s.Status))
		}
		if s.Cached {
			w = append(w, fmt.Sprintf("Exchange %s was answered from a cache, so the application may not have checked the login: send the request again with a query parameter that the cache has not seen.", s.ExchangeID))
		}
	}
	if d.Bodies == traffic.BodiesEmpty {
		w = append(w, "Both responses have no body, so compare their status and location.")
	}
	return w
}
