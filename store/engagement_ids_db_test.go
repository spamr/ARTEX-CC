package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestToolsRefuseOtherEngagementsIDs(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-ids")
	otherTask, otherExp := testEngagement(t, s, "engagement-ids-other")

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('ex-1',1,'t','GET','/api/me','http://t/api/me',200,'application/json',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	es := evidence.NewStore(t.TempDir())
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, taskID, expID)
	tools.RegisterEvidenceTools(reg, es, s, taskID, expID, tools.ExecConfig{}, nil)
	tools.RegisterTrafficTools(reg, tr, s, taskID, expID, nil)
	tools.RegisterOOBTools(reg, s, nil, taskID)
	run := func(name string, in map[string]any) tools.Result {
		t.Helper()
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	node := func(exp int64, kind string) int64 {
		t.Helper()
		state := "open"
		if kind == KindFact {
			state = "confirmed"
		}
		id, err := s.AddNode(ctx, exp, kind, map[string]any{"summary": kind, "text": kind}, 5, state, "agent", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	finding := func(task, exp int64) (int64, int64) {
		t.Helper()
		id, nodeID, err := s.AddFinding(ctx, tools.FindingInput{TaskID: task, ExplorationID: exp, VulnClass: "idor", Severity: "high", Summary: "idor", Evidence: "proof"})
		if err != nil {
			t.Fatal(err)
		}
		return id, nodeID
	}
	snapshot := func(task, exp int64) string {
		t.Helper()
		var out string
		if err := s.QueryRowContext(ctx, `SELECT json_build_array(
			(SELECT json_agg(n ORDER BY n.id) FROM exploration_nodes n WHERE n.exploration_id = $2),
			(SELECT json_agg(e ORDER BY e.src_id, e.rel, e.dst_id) FROM exploration_edges e WHERE e.exploration_id = $2),
			(SELECT json_agg(f ORDER BY f.id) FROM findings f WHERE f.task_id = $1),
			(SELECT json_agg(b ORDER BY b.id) FROM finding_traffic_bindings b JOIN findings f ON f.id = b.finding_id WHERE f.task_id = $1),
			(SELECT json_agg(b ORDER BY b.id) FROM finding_oob_bindings b JOIN findings f ON f.id = b.finding_id WHERE f.task_id = $1))::text`,
			task, exp).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	goal, fact, intent := node(expID, KindGoal), node(expID, KindFact), node(expID, KindIntent)
	own, ownNode := finding(taskID, expID)
	otherGoal, otherFact, otherIntent := node(otherExp, KindGoal), node(otherExp, KindFact), node(otherExp, KindIntent)
	other, otherNode := finding(otherTask, otherExp)
	otherMerged, _ := finding(otherTask, otherExp)
	if _, err := s.MergeFindings(ctx, otherTask, other, []int64{otherMerged}); err != nil {
		t.Fatal(err)
	}
	otherDone, err := s.AddNode(ctx, otherExp, KindIntent, map[string]any{"summary": "done"}, 5, "done", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	content := base64.StdEncoding.EncodeToString([]byte("poc"))

	ownCallback, otherCallback := addCallback(t, s, taskID), addCallback(t, s, otherTask)

	before, otherBefore := snapshot(taskID, expID), snapshot(otherTask, otherExp)
	for _, c := range []struct {
		tool string
		id   int64
		args func(id int64) map[string]any
	}{
		{"node_detail", otherNode, func(id int64) map[string]any { return map[string]any{"id": id} }},
		{"prove_goal", otherGoal, func(id int64) map[string]any { return map[string]any{"goal_id": id, "evidence_id": ownNode} }},
		{"prove_goal", otherNode, func(id int64) map[string]any { return map[string]any{"goal_id": goal, "evidence_id": id} }},
		{"start_intent", otherIntent, func(id int64) map[string]any { return map[string]any{"node_id": id, "owner": "sess-a"} }},
		{"complete_intent", otherIntent, func(id int64) map[string]any {
			return map[string]any{"node_id": id, "result": "done", "owner": "sess-a"}
		}},
		{"cancel_intent", otherIntent, func(id int64) map[string]any {
			return map[string]any{"node_id": id, "reason": "stale", "owner": "sess-a"}
		}},
		{"start_intent", otherDone, func(id int64) map[string]any { return map[string]any{"node_id": id, "owner": "sess-a"} }},
		{"complete_intent", otherDone, func(id int64) map[string]any {
			return map[string]any{"node_id": id, "result": "done", "owner": "sess-a"}
		}},
		{"cancel_intent", otherDone, func(id int64) map[string]any {
			return map[string]any{"node_id": id, "reason": "stale", "owner": "sess-a"}
		}},
		{"add_intent", otherFact, func(id int64) map[string]any { return map[string]any{"summary": "next", "parent_ids": []int64{id}} }},
		{"add_intent", otherGoal, func(id int64) map[string]any { return map[string]any{"summary": "next", "parent_ids": []int64{id}} }},
		{"record_fact", otherIntent, func(id int64) map[string]any {
			return map[string]any{"facts": []map[string]any{{"summary": "seen", "intent_id": id}}}
		}},
		{"report_finding", otherIntent, func(id int64) map[string]any {
			return map[string]any{"vulnclass": "xss", "severity": "low", "summary": "xss", "intent_id": id}
		}},
		{"dismiss_finding", other, func(id int64) map[string]any { return map[string]any{"finding_id": id, "reason": "false positive"} }},
		{"merge_findings", other, func(id int64) map[string]any {
			return map[string]any{"primary_id": id, "finding_ids": []int64{id, own}}
		}},
		{"merge_findings", other, func(id int64) map[string]any {
			return map[string]any{"primary_id": own, "finding_ids": []int64{own, id}}
		}},
		{"merge_findings", otherMerged, func(id int64) map[string]any {
			return map[string]any{"primary_id": id, "finding_ids": []int64{id, own}}
		}},
		{"bind_finding_traffic", other, func(id int64) map[string]any { return map[string]any{"finding_id": id, "snapshot_id": "ex-1"} }},
		{"bind_finding_oob", other, func(id int64) map[string]any {
			return map[string]any{"finding_id": id, "interaction_id": ownCallback}
		}},
		{"bind_finding_oob", otherCallback, func(id int64) map[string]any {
			return map[string]any{"finding_id": own, "interaction_id": id}
		}},
		{"save_evidence", other, func(id int64) map[string]any {
			return map[string]any{"finding_id": id, "kind": "other", "filename": "poc.txt", "content_base64": content}
		}},
		{"capture_command_output", other, func(id int64) map[string]any { return map[string]any{"finding_id": id, "command": "true"} }},
	} {
		errOf := func(id int64) string {
			t.Helper()
			r := run(c.tool, c.args(id))
			if !r.IsError {
				t.Errorf("%s accepted id %d: %s", c.tool, id, r.Content)
			}
			return strings.ReplaceAll(r.Content, strconv.FormatInt(id, 10), "ID")
		}
		if foreign, missing := errOf(c.id), errOf(c.id+1_000_000); foreign != missing {
			t.Errorf("%s: other engagement's id gets %q, a missing id %q", c.tool, foreign, missing)
		}
	}
	if after := snapshot(otherTask, otherExp); after != otherBefore {
		t.Errorf("refused calls changed the other engagement:\nbefore %s\nafter  %s", otherBefore, after)
	}
	if after := snapshot(taskID, expID); after != before {
		t.Errorf("refused calls changed this engagement:\nbefore %s\nafter  %s", before, after)
	}
	if saved, err := es.List(ctx, taskID, nil); err != nil || len(saved) != 0 {
		t.Errorf("refused calls saved evidence: %v, %v", saved, err)
	}

	merged, _ := finding(taskID, expID)
	dismissed, _ := finding(taskID, expID)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"node_detail", map[string]any{"id": ownNode}},
		{"add_intent", map[string]any{"summary": "next", "parent_ids": []int64{fact}}},
		{"start_intent", map[string]any{"node_id": intent, "owner": "sess-a"}},
		{"record_fact", map[string]any{"facts": []map[string]any{{"summary": "seen", "intent_id": intent}}}},
		{"report_finding", map[string]any{"vulnclass": "xss", "severity": "low", "summary": "xss", "intent_id": intent}},
		{"complete_intent", map[string]any{"node_id": intent, "result": "done", "owner": "sess-a"}},
		{"cancel_intent", map[string]any{"node_id": node(expID, KindIntent), "reason": "stale", "owner": "sess-a"}},
		{"prove_goal", map[string]any{"goal_id": goal, "evidence_id": ownNode}},
		{"bind_finding_traffic", map[string]any{"finding_id": own, "snapshot_id": "ex-1"}},
		{"save_evidence", map[string]any{"finding_id": own, "kind": "other", "filename": "poc.txt", "content_base64": content}},
		{"capture_command_output", map[string]any{"finding_id": own, "command": "true"}},
		{"merge_findings", map[string]any{"primary_id": own, "finding_ids": []int64{own, merged}}},
		{"dismiss_finding", map[string]any{"finding_id": dismissed, "reason": "false positive"}},
	} {
		if r := run(c.tool, c.args); r.IsError {
			t.Errorf("%s on this engagement's ids: %s", c.tool, r.Content)
		}
	}
	if after := snapshot(otherTask, otherExp); after != otherBefore {
		t.Errorf("calls on this engagement changed the other one:\nbefore %s\nafter  %s", otherBefore, after)
	}
}

func TestRecordCoverageRenewsOnlyThisEngagementsClaims(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-ids-renew")
	_, otherExp := testEngagement(t, s, "engagement-ids-renew-other")
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, taskID, expID)
	tool, _ := reg.Lookup("record_coverage")
	holder, err := tools.ClaimOwner(ctx, "sess-a")
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name    string
		exp     int64
		renewed bool
	}{{"other engagement's", otherExp, false}, {"this engagement's", expID, true}} {
		intent := addIntent(t, s, c.exp, c.name)
		if _, err := s.ClaimIntent(ctx, c.exp, intent, holder, time.Minute); err != nil {
			t.Fatal(err)
		}
		in, _ := json.Marshal(map[string]any{"surface": "/login", "risk_area": "sqli", "outcome": "needs_follow_up", "intent_id": intent, "owner": "sess-a"})
		if r, err := tool.Run(ctx, in); err != nil || r.IsError {
			t.Fatalf("record_coverage: %v %+v", err, r)
		}
		_, expires := claimExpiry(t, s, intent)
		if renewed := time.Until(expires.Time) > 2*time.Minute; renewed != c.renewed {
			t.Errorf("%s intent: claim expires in %s, renewed %v, want %v", c.name, time.Until(expires.Time), renewed, c.renewed)
		}
	}
}

func TestStoreWritesRefuseOtherEngagementsIDs(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-ids-store")
	otherTask, otherExp := testEngagement(t, s, "engagement-ids-store-other")

	goal, err := s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "g"}, 5, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	own, ownNode, err := s.AddFinding(ctx, tools.FindingInput{TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high", Summary: "idor"})
	if err != nil {
		t.Fatal(err)
	}
	otherGoal, err := s.AddNode(ctx, otherExp, KindGoal, map[string]any{"text": "g"}, 5, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	otherIntent, err := s.AddNode(ctx, otherExp, KindIntent, map[string]any{"summary": "i"}, 5, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	other, otherNode, err := s.AddFinding(ctx, tools.FindingInput{TaskID: otherTask, ExplorationID: otherExp, VulnClass: "idor", Severity: "high", Summary: "idor"})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ProveGoal(ctx, expID, otherGoal, ownNode); err == nil {
		t.Error("ProveGoal accepted another engagement's goal")
	}
	if err := s.ProveGoal(ctx, expID, goal, otherNode); err == nil {
		t.Error("ProveGoal accepted another engagement's evidence")
	}
	recordOn(t, s, otherExp, otherIntent, `C:\other.conf`)
	if _, err := s.ClaimIntent(ctx, expID, otherIntent, "sess-a", time.Hour); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("ClaimIntent of another engagement's intent: %v", err)
	}
	if changes, err := s.ListTargetChanges(ctx, otherExp, true); err != nil || len(changes) != 1 || changes[0].MaxUnownedSeconds != 0 {
		t.Errorf("other engagement's target changes = %+v, %v", changes, err)
	}
	if err := s.UpdateNodeFields(ctx, expID, otherIntent, "done", map[string]any{"result": "x"}); !errors.Is(err, tools.ErrNodeNotFound) {
		t.Errorf("UpdateNodeFields of another engagement's intent: %v", err)
	}
	res, err := s.AddIntents(ctx, expID, []tools.IntentInput{{Summary: "next", Priority: 5, ParentIDs: []int64{otherNode}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Errors[0] != fmt.Sprintf("parent_id %d does not exist", otherNode) {
		t.Errorf("AddIntents with another engagement's parent: %+v", res)
	}
	if err := s.DismissFinding(ctx, taskID, other, "false positive"); err == nil {
		t.Error("DismissFinding accepted another engagement's finding")
	}
	if _, err := s.MergeFindings(ctx, taskID, own, []int64{other}); err == nil {
		t.Error("MergeFindings accepted another engagement's finding")
	}
	legacy, _, err := s.AddFinding(ctx, tools.FindingInput{TaskID: taskID, ExplorationID: expID, VulnClass: "xss", Severity: "low", Summary: "xss"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecContext(ctx, `UPDATE findings SET merged_into = $1 WHERE id = $2`, other, legacy); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("primary finding %d was merged into finding %d, which is not a finding of this engagement", legacy, other)
	if _, err := s.MergeFindings(ctx, taskID, legacy, []int64{own}); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("MergeFindings into a finding merged across engagements: %v", err)
	}
	if err := s.BindFindingTraffic(ctx, taskID, other, "ex-1", "proof", "", 0); err == nil {
		t.Error("BindFindingTraffic accepted another engagement's finding")
	}
	if exists, err := s.FindingExists(ctx, taskID, other); err != nil || exists {
		t.Errorf("FindingExists of another engagement's finding = %v, %v", exists, err)
	}

	if n, err := s.NodeDetail(ctx, otherGoal); err != nil || n.State != "open" {
		t.Errorf("other engagement's goal = %+v, %v", n, err)
	}
	if n, err := s.NodeDetail(ctx, otherIntent); err != nil || n.State != "open" || n.Payload["result"] != nil {
		t.Errorf("other engagement's intent = %+v, %v", n, err)
	}
	if owner, exp := claimExpiry(t, s, otherIntent); owner != "" || exp.Valid {
		t.Errorf("other engagement's intent claimed by %q until %v", owner, exp)
	}
	if f, err := s.GetFinding(other); err != nil || f.Dismissed || f.MergedInto != nil {
		t.Errorf("other engagement's finding = %+v, %v", f, err)
	}
	if bindings, err := s.ListFindingTraffic(ctx, other); err != nil || len(bindings) != 0 {
		t.Errorf("other engagement's finding bindings = %v, %v", bindings, err)
	}
	if edges, err := s.Edges(ctx, expID, 0); err != nil || len(edges) != 0 {
		t.Errorf("this engagement's edges = %v, %v", edges, err)
	}
}

func TestToolsRefuseOtherEngagementsAssetsAndNodes(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-assets")
	otherTask, otherExp := testEngagement(t, s, "engagement-assets-other")
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, taskID, expID)
	run := func(name string, in map[string]any) tools.Result {
		t.Helper()
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	asset := func(domain string, tasks ...int64) int64 {
		t.Helper()
		var id int64
		for _, task := range tasks {
			var err error
			if id, err = s.InsertAsset(ctx, task, tools.AssetInput{Type: "root_domain", Domain: domain}); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	snapshot := func(task, exp int64) string {
		t.Helper()
		var out string
		if err := s.QueryRowContext(ctx, `SELECT json_build_array(
			(SELECT json_agg(n ORDER BY n.id) FROM exploration_nodes n WHERE n.exploration_id = $2),
			(SELECT json_agg(e ORDER BY e.src_id, e.rel, e.dst_id) FROM exploration_edges e WHERE e.exploration_id = $2),
			(SELECT json_agg(an ORDER BY an.node_id, an.asset_id) FROM exploration_anchors an
			 JOIN exploration_nodes n ON n.id = an.node_id WHERE n.exploration_id = $2),
			(SELECT json_agg(f ORDER BY f.id) FROM findings f WHERE f.task_id = $1),
			(SELECT json_agg(a ORDER BY a.id) FROM activity a WHERE a.exploration_id = $2))::text`,
			task, exp).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	listed := func(in map[string]any) []int64 {
		t.Helper()
		r := run("list_assets", in)
		var out struct {
			Assets []tools.Asset `json:"assets"`
		}
		if err := json.Unmarshal([]byte(r.Content), &out); r.IsError || err != nil {
			t.Fatalf("list_assets %v: %s", in, r.Content)
		}
		var ids []int64
		for _, a := range out.Assets {
			ids = append(ids, a.ID)
		}
		return ids
	}

	own := asset("engagement-assets-own.example", taskID)
	shared := asset("engagement-assets-shared.example", otherTask, taskID)
	other := asset("engagement-assets-other.example", otherTask)
	ownNode, err := s.AddNode(ctx, expID, KindFact, map[string]any{"summary": "own"}, 5, "confirmed", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	otherNode, err := s.AddNode(ctx, otherExp, KindFact, map[string]any{"summary": "other"}, 5, "confirmed", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}

	before, otherBefore := snapshot(taskID, expID), snapshot(otherTask, otherExp)
	for _, c := range []struct {
		tool string
		id   int64
		args func(id int64) map[string]any
	}{
		{"add_intent", other, func(id int64) map[string]any {
			return map[string]any{"summary": "probe", "asset_ids": []int64{own, id}}
		}},
		{"record_fact", other, func(id int64) map[string]any {
			return map[string]any{"facts": []map[string]any{{"summary": "seen", "asset_ids": []int64{own, id}}}}
		}},
		{"report_finding", other, func(id int64) map[string]any {
			return map[string]any{"vulnclass": "xss", "severity": "low", "summary": "xss", "asset_ids": []int64{own, id}}
		}},
		{"add_hint", other, func(id int64) map[string]any {
			return map[string]any{"text": "look here", "asset_ids": []int64{own, id}}
		}},
		{"log_activity", otherNode, func(id int64) map[string]any { return map[string]any{"action": "note", "node_id": id} }},
	} {
		errOf := func(id int64) string {
			t.Helper()
			r := run(c.tool, c.args(id))
			if !r.IsError {
				t.Errorf("%s accepted id %d: %s", c.tool, id, r.Content)
			}
			return strings.ReplaceAll(r.Content, strconv.FormatInt(id, 10), "ID")
		}
		if foreign, missing := errOf(c.id), errOf(c.id+1_000_000); foreign != missing {
			t.Errorf("%s: other engagement's id gets %q, a missing id %q", c.tool, foreign, missing)
		}
	}
	if after := snapshot(otherTask, otherExp); after != otherBefore {
		t.Errorf("refused calls changed the other engagement:\nbefore %s\nafter  %s", otherBefore, after)
	}
	if after := snapshot(taskID, expID); after != before {
		t.Errorf("refused calls changed this engagement:\nbefore %s\nafter  %s", before, after)
	}
	for _, id := range []int64{other, other + 1_000_000} {
		if ids := listed(map[string]any{"id": id}); len(ids) != 0 {
			t.Errorf("list_assets id %d = %v", id, ids)
		}
	}
	if ids := listed(map[string]any{"ids": []int64{own, shared, other}}); len(ids) != 2 || ids[0] != own || ids[1] != shared {
		t.Errorf("list_assets ids [%d %d %d] = %v", own, shared, other, ids)
	}

	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"add_intent", map[string]any{"summary": "probe", "asset_ids": []int64{own, shared}}},
		{"record_fact", map[string]any{"facts": []map[string]any{{"summary": "seen", "asset_ids": []int64{own, shared}}}}},
		{"report_finding", map[string]any{"vulnclass": "xss", "severity": "low", "summary": "xss", "asset_ids": []int64{own, shared}}},
		{"add_hint", map[string]any{"text": "look here", "asset_ids": []int64{own, shared}}},
		{"log_activity", map[string]any{"action": "note", "node_id": ownNode}},
	} {
		if r := run(c.tool, c.args); r.IsError {
			t.Errorf("%s on this engagement's ids: %s", c.tool, r.Content)
		}
	}
	var anchored, logged int
	if err := s.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM exploration_anchors an JOIN exploration_nodes n ON n.id = an.node_id
		 WHERE n.exploration_id = $1 AND an.asset_id IN ($2, $3)),
		(SELECT COUNT(*) FROM activity WHERE exploration_id = $1 AND node_id = $4)`,
		expID, own, shared, ownNode).Scan(&anchored, &logged); err != nil || anchored != 8 || logged != 1 {
		t.Errorf("this engagement's calls left %d anchors and %d activity rows, %v; want 8 and 1", anchored, logged, err)
	}
	if ids := listed(map[string]any{"id": shared}); len(ids) != 1 || ids[0] != shared {
		t.Errorf("list_assets id %d = %v", shared, ids)
	}
	if after := snapshot(otherTask, otherExp); after != otherBefore {
		t.Errorf("calls on this engagement changed the other one:\nbefore %s\nafter  %s", otherBefore, after)
	}
}

func TestStoreWritesRefuseOtherEngagementsAssetsAndNodes(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-assets-store")
	otherTask, otherExp := testEngagement(t, s, "engagement-assets-store-other")
	other, err := s.InsertAsset(ctx, otherTask, tools.AssetInput{Type: "root_domain", Domain: "engagement-assets-store-other.example"})
	if err != nil {
		t.Fatal(err)
	}
	otherNode, err := s.AddNode(ctx, otherExp, KindFact, map[string]any{"summary": "other"}, 5, "confirmed", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}

	want := fmt.Sprintf("asset_id %d is not an asset of this engagement; record it with insert_assets first", other)
	if _, err := s.AddNode(ctx, expID, KindHint, map[string]any{"text": "h"}, 0, "active", "agent", []int64{other}); err == nil || err.Error() != want {
		t.Errorf("AddNode anchored to another engagement's asset: %v", err)
	}
	if _, err := s.AddFact(ctx, expID, 0, map[string]any{"summary": "f"}, []int64{other}); err == nil || err.Error() != want {
		t.Errorf("AddFact anchored to another engagement's asset: %v", err)
	}
	res, err := s.AddIntents(ctx, expID, []tools.IntentInput{{Summary: "next", Priority: 5, AssetIDs: []int64{other}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Errors[0] != want {
		t.Errorf("AddIntents with another engagement's asset: %+v", res)
	}
	if _, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "xss", Severity: "low", Summary: "xss", AssetIDs: []int64{other},
	}); err == nil || err.Error() != want {
		t.Errorf("AddFinding with another engagement's asset: %v", err)
	}
	if _, err := s.LogActivity(ctx, expID, tools.ActivityEntry{Kind: "note", NodeID: otherNode}); !errors.Is(err, tools.ErrNodeNotFound) {
		t.Errorf("LogActivity on another engagement's node: %v", err)
	}
	if assets, _, err := s.ListAssets(ctx, tools.AssetFilter{TaskID: taskID, ID: other}); err != nil || len(assets) != 0 {
		t.Errorf("ListAssets by id of another engagement's asset = %+v, %v", assets, err)
	}
	if assets, _, err := s.ListAssets(ctx, tools.AssetFilter{TaskID: taskID, IDs: []int64{other}}); err != nil || len(assets) != 0 {
		t.Errorf("ListAssets by ids of another engagement's asset = %+v, %v", assets, err)
	}

	var nodes, anchors, findings, activity int
	if err := s.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = $2 AND state <> 'origin'),
		(SELECT COUNT(*) FROM exploration_anchors an JOIN exploration_nodes n ON n.id = an.node_id WHERE n.exploration_id = $2),
		(SELECT COUNT(*) FROM findings WHERE task_id = $1),
		(SELECT COUNT(*) FROM activity WHERE exploration_id = $2)`,
		taskID, expID).Scan(&nodes, &anchors, &findings, &activity); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || anchors != 0 || findings != 0 || activity != 0 {
		t.Errorf("refused writes left %d nodes, %d anchors, %d findings and %d activity rows", nodes, anchors, findings, activity)
	}
}

func TestAssetIDBatchesKeepThisEngagementsItems(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-assets-batch")
	otherTask, _ := testEngagement(t, s, "engagement-assets-batch-other")
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, taskID, expID)
	own, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "root_domain", Domain: "engagement-assets-batch-own.example"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.InsertAsset(ctx, otherTask, tools.AssetInput{Type: "root_domain", Domain: "engagement-assets-batch-other.example"})
	if err != nil {
		t.Fatal(err)
	}

	want := fmt.Sprintf("asset_id %d is not an asset of this engagement; record it with insert_assets first", other)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"record_fact", map[string]any{"facts": []map[string]any{
			{"summary": "kept fact", "asset_ids": []int64{own}}, {"summary": "refused fact", "asset_ids": []int64{own, other}},
		}}},
		{"add_intent", map[string]any{"intents": []map[string]any{
			{"summary": "kept intent", "asset_ids": []int64{own}}, {"summary": "refused intent", "asset_ids": []int64{own, other}},
		}}},
		{"add_hint", map[string]any{"hints": []map[string]any{
			{"text": "kept hint", "asset_ids": []int64{own}}, {"text": "refused hint", "asset_ids": []int64{own, other}},
		}}},
	} {
		tool, _ := reg.Lookup(c.tool)
		raw, err := json.Marshal(c.args)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			IDs    []int64           `json:"ids"`
			Errors map[string]string `json:"errors"`
		}
		if err := json.Unmarshal([]byte(r.Content), &out); r.IsError || err != nil {
			t.Fatalf("%s: %s", c.tool, r.Content)
		}
		if len(out.IDs) != 2 || out.IDs[0] == 0 || out.IDs[1] != 0 || len(out.Errors) != 1 || out.Errors["1"] != want {
			t.Errorf("%s = %s", c.tool, r.Content)
		}
	}

	var kept, refused, anchored int
	if err := s.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE COALESCE(payload->>'summary', payload->>'text') LIKE 'kept %'),
		COUNT(*) FILTER (WHERE COALESCE(payload->>'summary', payload->>'text') LIKE 'refused %'),
		(SELECT COUNT(*) FROM exploration_anchors an JOIN exploration_nodes n ON n.id = an.node_id
		 WHERE n.exploration_id = $1 AND an.asset_id = $2)
		FROM exploration_nodes WHERE exploration_id = $1`, expID, other).Scan(&kept, &refused, &anchored); err != nil {
		t.Fatal(err)
	}
	if kept != 3 || refused != 0 || anchored != 0 {
		t.Errorf("batches left %d kept nodes, %d refused nodes and %d anchors on the other engagement's asset", kept, refused, anchored)
	}
}

func TestUntestedAssetOfAnotherEngagementAnchorsAfterInsertAssets(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-assets-untested")
	otherTask, _ := testEngagement(t, s, "engagement-assets-untested-other")
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, taskID, expID)
	run := func(name string, in map[string]any) tools.Result {
		t.Helper()
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	untested := func() []int64 {
		t.Helper()
		r := run("list_untested_assets", map[string]any{"page_size": 100})
		var out struct {
			Assets []tools.Asset `json:"assets"`
		}
		if err := json.Unmarshal([]byte(r.Content), &out); r.IsError || err != nil {
			t.Fatalf("list_untested_assets: %s", r.Content)
		}
		var ids []int64
		for _, a := range out.Assets {
			ids = append(ids, a.ID)
		}
		return ids
	}

	root := fmt.Sprintf("untested%d.example", time.Now().UnixNano())
	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", root, "", "manual"); err != nil {
		t.Fatal(err)
	}
	asset, err := s.InsertAsset(ctx, otherTask, tools.AssetInput{Type: "subdomain", Domain: "www." + root})
	if err != nil {
		t.Fatal(err)
	}
	if ids := untested(); len(ids) != 0 {
		t.Fatalf("list_untested_assets = %v, want none of the other engagement's", ids)
	}

	fact := map[string]any{"facts": []map[string]any{{"summary": "www answers", "asset_ids": []int64{asset}}}}
	want := fmt.Sprintf("asset_id %d is not an asset of this engagement; record it with insert_assets first", asset)
	if r := run("record_fact", fact); !r.IsError || r.Content != want {
		t.Errorf("record_fact before insert_assets: %s", r.Content)
	}
	r := run("insert_assets", map[string]any{"assets": []map[string]any{{"type": "subdomain", "domain": "www." + root}}})
	var inserted struct {
		Results []struct {
			ID int64 `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(r.Content), &inserted); r.IsError || err != nil || len(inserted.Results) != 1 || inserted.Results[0].ID == asset {
		t.Fatalf("insert_assets: %s, want an asset of its own", r.Content)
	}
	own := inserted.Results[0].ID
	if ids := untested(); !slices.Equal(ids, []int64{own}) {
		t.Errorf("list_untested_assets after insert_assets = %v, want [%d]", ids, own)
	}
	if r := run("record_fact", fact); !r.IsError || r.Content != want {
		t.Errorf("record_fact on the other engagement's asset: %s", r.Content)
	}
	fact = map[string]any{"facts": []map[string]any{{"summary": "www answers", "asset_ids": []int64{own}}}}
	if r := run("record_fact", fact); r.IsError {
		t.Errorf("record_fact after insert_assets: %s", r.Content)
	}
	if ids := untested(); len(ids) != 0 {
		t.Errorf("list_untested_assets after anchoring = %v", ids)
	}
}
