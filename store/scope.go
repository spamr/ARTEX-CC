package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/publicsuffix"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type TaskScope struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	Kind        string    `json:"kind"`
	CompanyID   *int64    `json:"company_id,omitempty"`
	CompanyName string    `json:"company_name,omitempty"`
	Domain      string    `json:"domain,omitempty"`
	Net         string    `json:"net,omitempty"`
	Value       string    `json:"value,omitempty"`
	Source      string    `json:"source"`
	Reason      string    `json:"reason,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// taskScopeRestrictedSQL is true when task $1 already enforces a host scope.
const taskScopeRestrictedSQL = `
	EXISTS (SELECT 1 FROM task_scope WHERE task_id = $1 AND NOT pending
		AND kind IN ('company','root_domain','subdomain','ip','cidr'))
	OR EXISTS (SELECT 1 FROM tasks WHERE id = $1 AND company_id IS NOT NULL)`

// companyNamedSQL is true when some task's scope names company $1, also in an
// entry that waits for approval: the operator approves that entry for the
// lines the company had when it was proposed.
const companyNamedSQL = `
	EXISTS (SELECT 1 FROM task_scope WHERE company_id = $1 AND kind = 'company')
	OR EXISTS (SELECT 1 FROM tasks WHERE company_id = $1)`

// companyNamedElsewhereSQL is companyNamedSQL for the tasks other than $2.
const companyNamedElsewhereSQL = `
	EXISTS (SELECT 1 FROM task_scope WHERE company_id = $1 AND kind = 'company' AND task_id <> $2)
	OR EXISTS (SELECT 1 FROM tasks WHERE company_id = $1 AND id <> $2)`

// shareCompanySQL locks company $1 against AddCompanyScope, which holds it
// FOR NO KEY UPDATE while it decides from the tasks naming the company. A
// transaction that makes a task name or enforce the company takes it first,
// so that decision never misses one that has not committed yet.
const shareCompanySQL = `SELECT 1 FROM companies WHERE id = $1 FOR SHARE`

// shareCompaniesSQL takes that lock on several companies in the order an
// import locks them, by nkey, so that the two cannot wait for each other.
const shareCompaniesSQL = `SELECT 1 FROM companies WHERE id = ANY($1) ORDER BY nkey COLLATE "C" FOR SHARE`

// companyScopeApproval reports whether an agent's new host line for a company
// waits for approval (hold) or is enforced at once as auto_approved (auto).
// Without SetFirstScopeCallWhole a line needs approval also when no task names
// the company yet, since an agent's first entry can name it. Companies are
// shared, so the line widens every task whose scope names the company: it is
// auto-approved only when the opted-in engagement is the only such task.
func (s *Store) companyScopeApproval(ctx context.Context, tx *sql.Tx, companyID int64) (hold, auto bool, err error) {
	var named, elsewhere bool
	if err := tx.QueryRowContext(ctx, `SELECT `+companyNamedSQL+`, `+companyNamedElsewhereSQL,
		companyID, s.agentScopeAutoApproveTask).Scan(&named, &elsewhere); err != nil {
		return false, false, err
	}
	widens := named || !s.firstScopeCallWhole
	auto = widens && s.agentScopeAutoApproveTask > 0 && !elsewhere
	return widens && !auto, auto, nil
}

// companyEntryWaits reports whether a company entry from an agent or an import
// needs approval even as the first host entry of its task: without
// SetFirstScopeCallWhole, when the company has host lines that do not wait
// themselves. The caller holds a lock on the company that keeps AddCompanyScope
// out.
func (s *Store) companyEntryWaits(ctx context.Context, tx *sql.Tx, companyID int64) (waits bool, err error) {
	if s.firstScopeCallWhole {
		return false, nil
	}
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM company_scope
		WHERE company_id = $1 AND NOT pending AND kind IN ('domain','ip','cidr'))`, companyID).Scan(&waits)
	return waits, err
}

// localIPv4 is the private, CGNAT and loopback space, where a /8 still names
// one organization's network or one machine.
var localIPv4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
}

// checkDomainBreadth refuses a domain rule that names a public suffix ("com",
// "co.uk", "*.com", "github.io", "*.np"), which would put every domain under it
// in scope. A single-label name that is not a listed suffix, such as a lab host
// "juiceshop", is fine, and so is home.arpa, which is reserved for home and lab
// networks (RFC 8375). An IP address is not a suffix of anything.
func checkDomainBreadth(domain string) error {
	base := strings.TrimPrefix(hostname.ASCII(domain), "*.")
	if _, err := netip.ParseAddr(base); err == nil || base == "home.arpa" {
		return nil
	}
	suffix, icann := publicsuffix.PublicSuffix(base)
	if suffix == base && (icann || strings.Contains(suffix, ".")) {
		return fmt.Errorf("%s is a public suffix, which would put every domain under it in scope; scope a registrable domain such as example.%s instead", domain, base)
	}
	// Suffixes listed only through wildcard rules ("*.np", "*.kawasaki.jp")
	// report icann=false for the base itself, but every child is a suffix.
	if child := "x." + base; publicSuffixOf(child) == child {
		return fmt.Errorf("%s is a public suffix, which would put every domain under it in scope", domain)
	}
	return nil
}

// checkDomainRule validates a domain scope entry being added: an IP address
// belongs in an ip or cidr entry, and the domain must not be a public suffix.
func checkDomainRule(domain string) error {
	if _, err := netip.ParseAddr(strings.TrimPrefix(domain, "*.")); err == nil {
		return fmt.Errorf("%s is an IP address; add it as an ip or cidr entry instead", domain)
	}
	return checkDomainBreadth(domain)
}

func publicSuffixOf(domain string) string {
	s, _ := publicsuffix.PublicSuffix(domain)
	return s
}

// checkPrefixBreadth refuses a network that covers a large share of the
// internet. IPv4 needs /16 or narrower, except private, CGNAT and loopback
// space where /8 is fine; IPv6 needs /32 or narrower. IPv4-mapped prefixes are judged as
// the IPv4 range they match.
func checkPrefixBreadth(p netip.Prefix) error {
	p = p.Masked()
	addr, bits := p.Addr(), p.Bits()
	if addr.Is4In6() {
		addr, bits = addr.Unmap(), bits-96
	}
	if addr.Is4() {
		if bits >= 16 {
			return nil
		}
		if bits >= 8 {
			for _, q := range localIPv4 {
				if bits >= q.Bits() && q.Contains(addr) {
					return nil
				}
			}
		}
		return fmt.Errorf("%s is too broad for scope: public IPv4 ranges need /16 or narrower, so split a larger allocation into /16 rules", p)
	}
	if bits < 32 {
		return fmt.Errorf("%s is too broad for scope (IPv6 needs /32 or narrower)", p)
	}
	return nil
}

// scopeRuleValue is the rule a root_domain, subdomain, ip or cidr entry stores
// for value: for all but cidr the host value names, alone, in a URL or as
// host:port. A rule covers the whole host, whatever port or path value has.
func scopeRuleValue(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch kind {
	case "root_domain":
		d := domainRuleHost(value)
		if d == "" || strings.Contains(d, "*") {
			return "", fmt.Errorf("invalid root domain: %s (give a domain such as example.com, or a URL on it)", value)
		}
		root, _ := RootDomain(d)
		return root, checkDomainRule(root)
	case "subdomain":
		d := domainRuleHost(value)
		if d == "" {
			return "", fmt.Errorf("invalid subdomain: %s (give a host name such as app.example.com, a wildcard such as *.example.com, or a URL)", value)
		}
		return d, checkDomainRule(d)
	case "ip":
		cidr := ipRuleNet(value)
		if cidr == "" {
			return "", fmt.Errorf("invalid IP address: %s (give one address such as 203.0.113.7, or a URL on it; a block goes in a cidr entry)", value)
		}
		return cidr, nil
	default:
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR: %s", value)
		}
		return value, checkPrefixBreadth(p)
	}
}

// domainRuleHost is the host name, or *. wildcard, value names; "" for none.
func domainRuleHost(value string) string {
	host, user := targetHost(value)
	if user || !hostname.Plain(strings.TrimPrefix(host, "*.")) {
		return ""
	}
	return DomainKey(host)
}

// ipRuleNet is the one-address network of the IP address value names; "" for
// none.
func ipRuleNet(value string) string {
	host, user := targetHost(value)
	a, err := netip.ParseAddr(host)
	if user || err != nil || a.Zone() != "" {
		return ""
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()).String()
}

// AddTaskScope records one scope entry, as AddTaskScopes does, and reports
// whether it is pending.
func (s *Store) AddTaskScope(ctx context.Context, taskID int64, kind, value, reason, source string) (bool, error) {
	res, err := s.AddTaskScopes(ctx, taskID, []tools.ScopeInput{{Kind: kind, Value: value}}, reason, source)
	if err != nil {
		return false, err
	}
	return res[0].Pending, res[0].Err
}

// AddTaskScopes records the scope entries of one call. An agent's entries that
// would widen a task already restricted to a host scope when the call began are
// pending: listed for the operator to approve, but not enforced, unless the
// task is the engagement that opted in to agent scope auto-approve, which
// enforces them at once and marks them auto_approved. On a task without a host
// scope all of them take effect with SetFirstScopeCallWhole on, and only the
// first host entry with it off, and not a company entry that brings hosts with
// it. Entries from other sources take effect at once and approve a matching
// pending one.
// An entry that cannot be stored has its reason in Err and does not affect the
// others.
func (s *Store) AddTaskScopes(ctx context.Context, taskID int64, entries []tools.ScopeInput, reason, source string) ([]tools.ScopeResult, error) {
	if source == "" {
		source = "agent"
	}
	if taskID <= 0 {
		return nil, fmt.Errorf("task_id is required")
	}
	out := make([]tools.ScopeResult, len(entries))
	rows := make([]TaskScope, len(entries))
	valid, hosts := false, false
	var companies []int64
	for i, e := range entries {
		rows[i], out[i].Rule, out[i].Err = s.taskScopeRow(ctx, e.Kind, e.Value)
		if out[i].Err == nil {
			valid = true
			hosts = hosts || isHostScope(e.Kind)
			if rows[i].CompanyID != nil {
				companies = append(companies, *rows[i].CompanyID)
			}
		}
	}
	if !valid {
		return out, nil
	}

	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id = $1 FOR NO KEY UPDATE`, taskID).Scan(&taskID); err == sql.ErrNoRows {
		return nil, fmt.Errorf("task %d not found", taskID)
	} else if err != nil {
		return nil, err
	}
	if len(companies) > 0 {
		if _, err := tx.ExecContext(ctx, shareCompaniesSQL, companies); err != nil {
			return nil, err
		}
	}
	restricted := false
	if source == "agent" && hosts {
		if err := tx.QueryRowContext(ctx, `SELECT `+taskScopeRestrictedSQL, taskID).Scan(&restricted); err != nil {
			return nil, err
		}
	}
	auto := s.autoApprovesTask(taskID)
	// An entry that already waits for approval is not part of the first scope:
	// it is enforced only while no entry of this call restricts the task.
	restrictedNow := restricted
	for i, ts := range rows {
		if out[i].Err != nil {
			continue
		}
		if _, err := tx.ExecContext(ctx, `SAVEPOINT scope_entry`); err != nil {
			return nil, err
		}
		host := isHostScope(ts.Kind)
		widensNow := host && restrictedNow
		widens := widensNow && (restricted || !s.firstScopeCallWhole)
		if source == "agent" && ts.Kind == "company" && !widensNow {
			waits, err := s.companyEntryWaits(ctx, tx, *ts.CompanyID)
			if err != nil {
				return nil, err
			}
			widens, widensNow = waits, waits
		}
		pending, err := insertTaskScope(ctx, tx, taskID, ts, reason, source, widens, widensNow, auto)
		if err != nil {
			if _, rerr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT scope_entry`); rerr != nil {
				return nil, err
			}
			out[i].Err = err
			continue
		}
		out[i].Pending = pending
		out[i].HeldByPolicy = pending && !restricted && !s.firstScopeCallWhole
		restrictedNow = restrictedNow || source == "agent" && host && !pending
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// isHostScope reports whether entries of kind restrict which hosts are in
// scope, as taskScopeRestrictedSQL counts them.
func isHostScope(kind string) bool { return kind != "icp" && kind != "keyword" }

// taskScopeRow validates an entry and returns the row that stores it and the
// rule it stands for.
func (s *Store) taskScopeRow(ctx context.Context, kind, value string) (ts TaskScope, rule string, err error) {
	ts.Kind = kind
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, "", fmt.Errorf("value must not be empty")
	}
	switch kind {
	case "company":
		var companyID int64
		if id, perr := strconv.ParseInt(value, 10, 64); perr == nil {
			err = s.QueryRowContext(ctx, `SELECT id FROM companies WHERE id = $1`, id).Scan(&companyID)
		} else {
			err = s.QueryRowContext(ctx, `SELECT id FROM companies WHERE nkey = $1`, companyNKey(value)).Scan(&companyID)
		}
		if err == sql.ErrNoRows {
			err = fmt.Errorf("company not found: %s", value)
		}
		ts.CompanyID = &companyID
		return ts, value, err
	case "root_domain", "subdomain":
		ts.Domain, err = scopeRuleValue(kind, value)
		return ts, ts.Domain, err
	case "ip", "cidr":
		ts.Net, err = scopeRuleValue(kind, value)
		return ts, ts.Net, err
	case "icp", "keyword":
		ts.Value = value
		return ts, value, nil
	}
	return ts, "", fmt.Errorf("unknown scope kind: %s", kind)
}

// insertTaskScope stores ts, whose company the caller locked with
// shareCompaniesSQL, and reports whether it is pending. widens is
// whether it needs approval as a new entry, widensNow as one that is already
// pending, and auto whether the task approves agents' entries itself.
func insertTaskScope(ctx context.Context, tx *sql.Tx, taskID int64, ts TaskScope, reason, source string, widens, widensNow, auto bool) (pending bool, err error) {
	var companyVal any
	if ts.CompanyID != nil {
		companyVal = *ts.CompanyID
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO task_scope (task_id, kind, company_id, domain, net, value, source, reason, pending, auto_approved)
		VALUES ($1, $2, $3, $4, $5::cidr, $6, $7, NULLIF($8, ''), $9, $10)
		ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''))
		DO UPDATE SET pending = task_scope.pending AND $11,
			auto_approved = EXCLUDED.source = 'agent'
				AND (task_scope.auto_approved OR (task_scope.pending AND $12)),
			updated_at = CASE WHEN task_scope.pending AND NOT $11 THEN now() ELSE task_scope.updated_at END
		RETURNING pending`,
		taskID, ts.Kind, companyVal, nilIfEmpty(ts.Domain), nilIfEmpty(ts.Net), nilIfEmpty(ts.Value), source, reason,
		widens && !auto, widens && auto, widensNow && !auto, widensNow && auto,
	).Scan(&pending)
	return pending, err
}

func (s *Store) ListTaskScope(ctx context.Context, taskID int64) ([]int64, error) {
	rows, err := s.QueryContext(ctx, `SELECT id FROM task_scope WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// scopeCompanyIDsSQL selects the companies whose company_scope applies to task
// $1: every task_scope company entry plus the task's own company_id.
const scopeCompanyIDsSQL = `
	SELECT company_id FROM task_scope WHERE task_id = $1 AND kind = 'company' AND NOT pending
	UNION SELECT company_id FROM tasks WHERE id = $1 AND company_id IS NOT NULL`

// ListScopeRules returns the task's own scope entries followed by the scope of
// every company the task covers, the same sources IsInScope consults. A stored
// rule too broad to enforce comes back with kind "refused" and the reason.
// Under a scope ceiling (SetScopeCeiling) the domain, IP and CIDR rules are
// those that lie inside both scopes.
func (s *Store) ListScopeRules(ctx context.Context, taskID int64) ([]tools.ScopeRule, error) {
	rules, err := s.listTaskScopeRules(ctx, taskID)
	if err != nil || !s.underCeiling(taskID) {
		return rules, err
	}
	sc, err := s.LoadScope(ctx, taskID)
	if err != nil || sc.ceiling.Open() {
		return rules, err
	}
	top, err := s.listTaskScopeRules(ctx, s.scopeCeilingTask)
	if err != nil {
		return nil, err
	}
	out := []tools.ScopeRule{}
	limited := map[string]bool{}
	for i, r := range append(rules, top...) {
		switch r.Kind {
		case "root_domain", "subdomain", "domain", "ip", "cidr":
			if !limited[r.Value] && sc.Check(r.Value).InScope {
				limited[r.Value] = true
				out = append(out, r)
			}
		default:
			if i < len(rules) {
				out = append(out, r)
			}
		}
	}
	if len(limited) == 0 {
		out = append(out, tools.ScopeRule{Kind: "refused", Value: fmt.Sprintf("engagement %d", taskID), Reason: ceilingRefusal(s.scopeCeilingTask, "no rule lies in both scopes").Reason})
	}
	return out, nil
}

func (s *Store) listTaskScopeRules(ctx context.Context, taskID int64) ([]tools.ScopeRule, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT kind, value, reason FROM (
			SELECT 0 AS src, ts.id, ts.kind,
				COALESCE(ts.domain, ts.net::text, ts.value, c.name, '') AS value,
				COALESCE(ts.reason, '') AS reason
			FROM task_scope ts LEFT JOIN companies c ON c.id = ts.company_id
			WHERE ts.task_id = $1 AND NOT ts.pending
			UNION ALL
			SELECT 1, cs.id, cs.kind,
				COALESCE(cs.domain, cs.net::text, cs.value, cs.raw),
				COALESCE(cs.reason, '')
			FROM company_scope cs
			WHERE NOT cs.pending AND cs.company_id IN (`+scopeCompanyIDsSQL+`)
		) r ORDER BY src, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []tools.ScopeRule{}
	for rows.Next() {
		var r tools.ScopeRule
		if err := rows.Scan(&r.Kind, &r.Value, &r.Reason); err != nil {
			return nil, err
		}
		if err := scopeRuleBreadth(r.Kind, r.Value); err != nil {
			// Kept as a rule that matches nothing rather than dropped, so a
			// scope made only of refused rules never reads as empty, which
			// plugins following the server would take as "allow everything".
			skipBroadRule(r.Value, err)
			r.Kind, r.Reason = "refused", err.Error()
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// scopeRuleBreadth applies the breadth checks to a stored rule's kind and value.
func scopeRuleBreadth(kind, value string) error {
	switch kind {
	case "root_domain", "subdomain", "domain":
		return checkDomainBreadth(value)
	case "ip", "cidr":
		if p, err := netip.ParsePrefix(value); err == nil {
			return checkPrefixBreadth(p)
		}
	}
	return nil
}

// taskCompaniesSQL selects every company task $1 names, including in pending
// entries, so the operator sees the lines an approval would bring in.
const taskCompaniesSQL = `
	SELECT company_id FROM task_scope WHERE task_id = $1 AND kind = 'company'
	UNION SELECT company_id FROM tasks WHERE id = $1 AND company_id IS NOT NULL`

// ListScopeEntries returns the task's scope entries and the scope lines of
// the companies it names, pending ones included. Entries too broad to enforce
// carry the reason in Ignored. A line whose company only an entry waiting for
// approval names is pending with WithCompany set, unless it waits itself.
func (s *Store) ListScopeEntries(ctx context.Context, taskID int64) ([]tools.ScopeEntry, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT ts.id, 'task' AS tbl, ts.kind,
			COALESCE(ts.domain, ts.net::text, ts.value, c.name, ''),
			COALESCE(c.name, ''), ts.source, COALESCE(ts.reason, ''), ts.pending, false, ts.auto_approved, ts.created_at
		FROM task_scope ts LEFT JOIN companies c ON c.id = ts.company_id
		WHERE ts.task_id = $1
		UNION ALL
		SELECT cs.id, 'company', cs.kind,
			COALESCE(cs.domain, cs.net::text, cs.value, cs.raw),
			c.name, 'agent', COALESCE(cs.reason, ''), cs.pending OR NOT covered.yes, NOT cs.pending AND NOT covered.yes,
			cs.auto_approved, cs.created_at
		FROM company_scope cs JOIN companies c ON c.id = cs.company_id
		CROSS JOIN LATERAL (SELECT cs.company_id IN (`+scopeCompanyIDsSQL+`) AS yes) covered
		WHERE cs.company_id IN (`+taskCompaniesSQL+`)
		ORDER BY tbl DESC, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []tools.ScopeEntry{}
	for rows.Next() {
		var e tools.ScopeEntry
		if err := rows.Scan(&e.ID, &e.Table, &e.Kind, &e.Value, &e.Company, &e.Source, &e.Reason, &e.Pending, &e.WithCompany, &e.AutoApproved, &e.CreatedAt); err != nil {
			return nil, err
		}
		if err := scopeRuleBreadth(e.Kind, e.Value); err != nil {
			e.Ignored = err.Error()
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ApproveScopeEntry enforces a pending entry of the task's scope or of a
// company the task names.
func (s *Store) ApproveScopeEntry(ctx context.Context, taskID int64, table string, id int64) error {
	switch table {
	case "task":
		tx, err := s.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck
		var companyID sql.NullInt64
		err = tx.QueryRowContext(ctx, `SELECT company_id FROM task_scope WHERE task_id = $1 AND id = $2`, taskID, id).Scan(&companyID)
		if err == sql.ErrNoRows {
			return tools.ErrScopeEntryNotFound
		} else if err != nil {
			return err
		}
		if companyID.Valid {
			if _, err := tx.ExecContext(ctx, shareCompanySQL, companyID.Int64); err != nil {
				return err
			}
		}
		if err := scopeRowAffected(tx.ExecContext(ctx,
			`UPDATE task_scope SET pending = false, updated_at = now() WHERE task_id = $1 AND id = $2`, taskID, id)); err != nil {
			return err
		}
		return tx.Commit()
	case "company":
		q := `UPDATE company_scope SET pending = false, updated_at = now() WHERE id = $2 AND company_id IN (` + taskCompaniesSQL + `)`
		return scopeRowAffected(s.ExecContext(ctx, q, taskID, id))
	default:
		return fmt.Errorf("unknown scope table: %s", table)
	}
}

// kindScopeDeclined is the activity kind of a declined scope entry. Its
// metadata, which log_activity cannot set, tells it from an agent's own entry.
const kindScopeDeclined = "scope_declined"

// maxScopeDeclines is how many declined entries are kept per engagement.
const maxScopeDeclines = 200

// declinedScope is an entry as it was when the operator declined it.
type declinedScope struct {
	Table   string `json:"table"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Company string `json:"company,omitempty"`
}

// DeleteScopeEntry removes an entry of the task's scope or of a company the
// task names. For a pending entry this is how the operator declines it, which
// is logged for every engagement whose agents could see it wait: the task, or
// for a company line each one whose scope names the company.
func (s *Store) DeleteScopeEntry(ctx context.Context, taskID int64, table string, id int64) error {
	var seenBy, del string
	seenArg := taskID
	switch table {
	case "task":
		seenBy = `t.id = $1`
		del = `DELETE FROM task_scope WHERE task_id = $1 AND id = $2
			RETURNING pending, kind, COALESCE(domain, net::text, value, (SELECT name FROM companies WHERE id = company_id), ''), ''`
	case "company":
		seenArg = id
		seenBy = `EXISTS (SELECT 1 FROM company_scope cs WHERE cs.id = $1 AND (cs.company_id = t.company_id
			OR EXISTS (SELECT 1 FROM task_scope ts WHERE ts.task_id = t.id AND ts.kind = 'company' AND ts.company_id = cs.company_id)))`
		del = `DELETE FROM company_scope WHERE id = $2 AND company_id IN (` + taskCompaniesSQL + `)
			RETURNING pending, kind, COALESCE(domain, net::text, value, raw), (SELECT name FROM companies WHERE id = company_id)`
	default:
		return fmt.Errorf("unknown scope table: %s", table)
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	// The lock DeleteEngagement takes first, so that it cannot hold the entry
	// while it waits for this transaction. In id order for two declines whose
	// companies share engagements.
	seen, err := queryIDs(ctx, tx, `SELECT e.id FROM explorations e JOIN tasks t ON t.exploration_id = e.id
		WHERE `+seenBy+` ORDER BY e.id FOR NO KEY UPDATE OF e`, seenArg)
	if err != nil {
		return err
	}
	var pending bool
	d := declinedScope{Table: table}
	err = tx.QueryRowContext(ctx, del, taskID, id).Scan(&pending, &d.Kind, &d.Value, &d.Company)
	if err == sql.ErrNoRows {
		return tools.ErrScopeEntryNotFound
	} else if err != nil {
		return err
	}
	if pending {
		if err := logScopeDeclined(ctx, tx, slices.Collect(maps.Keys(seen)), d); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func logScopeDeclined(ctx context.Context, tx *sql.Tx, explorations []int64, d declinedScope) error {
	meta, err := json.Marshal(map[string]any{kindScopeDeclined: d})
	if err != nil {
		return err
	}
	summary := fmt.Sprintf("Operator declined scope entry: %s %s", d.Kind, d.Value)
	if d.Company != "" {
		summary += " of " + d.Company
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO activity (exploration_id, worker, kind, summary, metadata)
		SELECT unnest($1::bigint[]), 'operator', $2, $3, $4::jsonb`, explorations, kindScopeDeclined, summary, string(meta)); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM activity WHERE id IN (
		SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY exploration_id ORDER BY id DESC) AS n
			FROM activity WHERE exploration_id = ANY($1) AND kind = $2 AND metadata ? $2) d
		WHERE n > $3)`, explorations, kindScopeDeclined, maxScopeDeclines)
	return err
}

func scopeRowAffected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return tools.ErrScopeEntryNotFound
	}
	return nil
}

func (s *Store) DeleteTaskScope(id, taskID int64) error {
	res, err := s.Exec(`DELETE FROM task_scope WHERE id = $1 AND task_id = $2`, id, taskID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("scope entry not found")
	}
	return nil
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Store) IsInScope(ctx context.Context, taskID int64, target string) (bool, string, string, error) {
	res, err := s.CheckScope(ctx, taskID, []string{target})
	if err != nil {
		return false, "", "", err
	}
	return res[0].InScope, res[0].Reason, res[0].Rule, nil
}

// CheckScope answers IsInScope for each target, loading the task's rules
// once for all of them. Under a scope ceiling (SetScopeCeiling) a target must
// be in that scope too.
func (s *Store) CheckScope(ctx context.Context, taskID int64, targets []string) ([]tools.ScopeCheck, error) {
	out, err := s.checkTaskScope(ctx, taskID, targets)
	if err != nil || !s.underCeiling(taskID) {
		return out, err
	}
	top, err := s.checkTaskScope(ctx, s.scopeCeilingTask, targets)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i] = limitCheck(out[i], top[i], s.scopeCeilingTask)
	}
	return out, nil
}

// unreadTarget is the reason for a target that names no single host.
const unreadTarget = "could not parse target"

func (s *Store) underCeiling(taskID int64) bool {
	return s.scopeCeilingTask > 0 && s.scopeCeilingTask != taskID
}

// limitCheck is the answer for a target that got c from its own engagement's
// scope and top from the scope of engagement ceiling, which limits it.
func limitCheck(c, top tools.ScopeCheck, ceiling int64) tools.ScopeCheck {
	switch {
	case !top.InScope && top.Reason != unreadTarget:
		return ceilingRefusal(ceiling, top.Reason)
	case !c.InScope || c.Rule != "" && top.InScope:
		return c
	}
	return top
}

func ceilingRefusal(ceiling int64, reason string) tools.ScopeCheck {
	return tools.ScopeCheck{Reason: fmt.Sprintf("outside the scope of engagement %d, which serve started with and which limits every engagement (%s); "+
		"to allow it, the operator adds it to engagement %d on the web UI Scope page (serve --web), or points .artex.json at the engagement it belongs to and restarts serve", ceiling, reason, ceiling)}
}

func (s *Store) checkTaskScope(ctx context.Context, taskID int64, targets []string) ([]tools.ScopeCheck, error) {
	hosts := make([]string, len(targets))
	named := false
	for i, t := range targets {
		hosts[i] = extractScopeTarget(t)
		named = named || strings.TrimSpace(t) != ""
	}
	var rules []scopeCheckRule
	exists := true
	if taskID > 0 && named {
		if err := s.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tasks WHERE id = $1)`, taskID).Scan(&exists); err != nil {
			return nil, err
		}
	}
	if taskID > 0 && named && exists {
		taskRules, err := s.loadTaskScopeRules(ctx, taskID)
		if err != nil {
			return nil, err
		}
		rules = append(rules, taskRules...)

		companyRules, err := s.loadCompanyScopeRules(ctx, taskID)
		if err != nil {
			return nil, err
		}
		rules = append(rules, companyRules...)
	}

	spans := cidrSpans(rules)
	var unscoped []string
	unscopedLoaded := false
	out := make([]tools.ScopeCheck, len(targets))
	for i, target := range targets {
		host := hosts[i]
		if strings.TrimSpace(target) == "" {
			out[i] = tools.ScopeCheck{Reason: unreadTarget}
			continue
		}
		if !exists {
			out[i] = tools.ScopeCheck{Reason: fmt.Sprintf("engagement %d does not exist", taskID)}
			continue
		}
		if c, ok := matchScopeRules(host, rules, spans); ok {
			out[i] = c
			continue
		}
		if taskID > 0 && !unscopedLoaded {
			var err error
			if unscoped, err = s.companiesWithoutHostScope(ctx, taskID); err != nil {
				return nil, err
			}
			unscopedLoaded = true
		}
		out[i] = unmatchedScope(host, rules, unscoped)
	}
	return out, nil
}

// Scope is a task's enforced scope as IsInScope applies it, loaded once for a
// caller that checks too many hosts to query the database for each.
type Scope struct {
	rules    []scopeCheckRule
	spans    []addrSpan
	unscoped []string
	// missing is the task id when the task does not exist, as after
	// delete_engagement; such a scope allows nothing.
	missing int64
	// ceiling is the scope of engagement ceilingTask, which limits this one
	// (SetScopeCeiling), this scope itself when it is that engagement's, and
	// nil without a ceiling.
	ceiling     *Scope
	ceilingTask int64
}

// LoadScope reads the task's scope: its own entries and those of the
// companies it covers, pending entries left out. Without a task the scope is
// empty, which allows everything; a task that does not exist allows nothing.
// A scope ceiling (SetScopeCeiling) limits all of them.
func (s *Store) LoadScope(ctx context.Context, taskID int64) (*Scope, error) {
	sc, err := s.loadTaskScope(ctx, taskID)
	if err != nil || s.scopeCeilingTask <= 0 {
		return sc, err
	}
	sc.ceiling, sc.ceilingTask = sc, s.scopeCeilingTask
	if s.underCeiling(taskID) {
		sc.ceiling, err = s.loadTaskScope(ctx, s.scopeCeilingTask)
	}
	return sc, err
}

func (s *Store) loadTaskScope(ctx context.Context, taskID int64) (*Scope, error) {
	sc := &Scope{}
	if taskID <= 0 {
		return sc, nil
	}
	var exists bool
	if err := s.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tasks WHERE id = $1)`, taskID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		sc.missing = taskID
		return sc, nil
	}
	taskRules, err := s.loadTaskScopeRules(ctx, taskID)
	if err != nil {
		return nil, err
	}
	companyRules, err := s.loadCompanyScopeRules(ctx, taskID)
	if err != nil {
		return nil, err
	}
	sc.rules = append(taskRules, companyRules...)
	sc.spans = cidrSpans(sc.rules)
	if sc.unscoped, err = s.companiesWithoutHostScope(ctx, taskID); err != nil {
		return nil, err
	}
	return sc, nil
}

// Check answers IsInScope for host, a host name or IP address without a port.
func (sc *Scope) Check(host string) tools.ScopeCheck {
	c := sc.check(host)
	if sc.ceiling == nil || sc.ceiling == sc {
		return c
	}
	return limitCheck(c, sc.ceiling.check(host), sc.ceilingTask)
}

func (sc *Scope) check(host string) tools.ScopeCheck {
	if host == "" {
		return tools.ScopeCheck{Reason: unreadTarget}
	}
	if sc.missing > 0 {
		return tools.ScopeCheck{Reason: fmt.Sprintf("engagement %d does not exist", sc.missing)}
	}
	if c, ok := matchScopeRules(host, sc.rules, sc.spans); ok {
		return c
	}
	return unmatchedScope(host, sc.rules, sc.unscoped)
}

// Ceiling is the scope that limits every engagement, nil without one.
func (sc *Scope) Ceiling() *Scope { return sc.ceiling }

// Near is the first rule that shares host's registered domain, "" when none
// does. For a host outside the ceiling it is a rule of the ceiling.
func (sc *Scope) Near(host string) string {
	if sc.ceiling != nil && sc.ceiling != sc && !sc.ceiling.check(host).InScope {
		return sc.ceiling.Near(host)
	}
	d := audit.RegisteredDomain(hostname.ASCII(host))
	if d == "" {
		return ""
	}
	for _, r := range sc.rules {
		if r.registered == d {
			return r.raw
		}
	}
	return ""
}

// Open reports whether the scope has no host rules of its own, which Check
// treats as every host the ceiling allows in scope.
func (sc *Scope) Open() bool {
	return sc.missing == 0 && len(sc.rules) == 0 && len(sc.unscoped) == 0
}

func matchScopeRules(host string, rules []scopeCheckRule, spans []addrSpan) (tools.ScopeCheck, bool) {
	host = hostname.ASCII(host)
	// A zone can hold any text, a domain or a second address among it, and
	// programs read it differently, so no rule covers a target with one.
	if strings.Contains(host, "%") {
		return tools.ScopeCheck{}, false
	}
	if lo, hi, ok := addrRange(host); ok {
		if !rangeCovered(lo, hi, spans) {
			return tools.ScopeCheck{}, false
		}
		return tools.ScopeCheck{InScope: true, Reason: "every address lies inside the CIDR rules"}, true
	}
	ip := net.ParseIP(host)
	// Domain rules compare the end of host, so it must be one name.
	if ip == nil && !hostname.Plain(strings.TrimPrefix(host, "*.")) {
		return tools.ScopeCheck{}, false
	}
	for _, r := range rules {
		if ip != nil && r.net != nil {
			if r.net.Contains(ip) {
				return tools.ScopeCheck{InScope: true, Reason: "IP matches CIDR rule", Rule: r.raw}, true
			}
			continue
		}
		if ip == nil && r.domain != "" && matchesDomain(host, r.domain) {
			return tools.ScopeCheck{InScope: true, Reason: "domain matches scope rule", Rule: r.raw}, true
		}
	}
	return tools.ScopeCheck{}, false
}

// addrRange reads a target that names a block of addresses, a CIDR block
// such as 10.0.0.0/16 or a range such as 10.0.0.1-10.0.0.254, as its lowest
// and highest address.
func addrRange(host string) (lo, hi netip.Addr, ok bool) {
	if p, err := netip.ParsePrefix(host); err == nil {
		return p.Masked().Addr(), lastAddr(p), true
	}
	from, to, found := strings.Cut(host, "-")
	if !found {
		return lo, hi, false
	}
	lo, err1 := netip.ParseAddr(from)
	hi, err2 := netip.ParseAddr(to)
	if err1 != nil || err2 != nil || lo.Is4() != hi.Is4() {
		return lo, hi, false
	}
	if hi.Less(lo) {
		lo, hi = hi, lo
	}
	return lo, hi, true
}

// addrSpan is the first and last address of a CIDR rule.
type addrSpan struct{ first, last netip.Addr }

// cidrSpans lists the CIDR rules' spans sorted by their first address, as
// rangeCovered takes them.
func cidrSpans(rules []scopeCheckRule) []addrSpan {
	var spans []addrSpan
	for _, r := range rules {
		if p, ok := netipPrefix(r.net); ok {
			spans = append(spans, addrSpan{p.Masked().Addr(), lastAddr(p)})
		}
	}
	slices.SortFunc(spans, func(a, b addrSpan) int { return a.first.Compare(b.first) })
	return spans
}

// rangeCovered reports whether the spans, sorted as cidrSpans gives them,
// together hold every address from lo to hi: they leave no gap from lo on
// before one reaches hi.
func rangeCovered(lo, hi netip.Addr, spans []addrSpan) bool {
	next := lo
	for _, sp := range spans {
		if sp.first.Is4() != lo.Is4() {
			continue
		}
		if next.Less(sp.first) {
			return false
		}
		if sp.last.Compare(next) >= 0 {
			if sp.last.Compare(hi) >= 0 {
				return true
			}
			next = sp.last.Next()
		}
	}
	return false
}

// lastAddr is the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func netipPrefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	bits, _ := n.Mask.Size()
	a = a.Unmap()
	if a.Is4() && bits > 32 {
		bits -= 96
	}
	return netip.PrefixFrom(a, bits), true
}

// readableHost reports whether host, in the form matchScopeRules compares, is
// something a scope rule could match.
func readableHost(host string) bool {
	host = hostname.ASCII(host)
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	_, _, block := addrRange(host)
	return block || hostname.Plain(strings.TrimPrefix(host, "*."))
}

// unmatchedScope is the answer for a host no rule matches, "" for a target
// that could not be read, given the task's companies without an enforceable
// rule.
func unmatchedScope(host string, rules []scopeCheckRule, unscoped []string) tools.ScopeCheck {
	if len(rules) == 0 && len(unscoped) == 0 {
		return tools.ScopeCheck{InScope: true, Reason: "no scope rules defined (permissive default)"}
	}
	if !readableHost(host) {
		return tools.ScopeCheck{Reason: unreadTarget}
	}
	if len(unscoped) > 0 {
		return tools.ScopeCheck{Reason: fmt.Sprintf("target does not match any scope rule; company %s has no domain/IP/CIDR scope, add it with add_company_scope", strings.Join(unscoped, ", "))}
	}
	var skipped []string
	for _, r := range rules {
		if r.tooBroad {
			skipped = append(skipped, r.raw)
		}
	}
	if len(skipped) > 0 {
		return tools.ScopeCheck{Reason: "target does not match any scope rule; skipped too-broad rules: " + strings.Join(skipped, ", ")}
	}
	return tools.ScopeCheck{Reason: "target does not match any scope rule"}
}

type scopeCheckRule struct {
	domain string
	// registered is domain's registered domain, "" when it has none.
	registered string
	net        *net.IPNet
	raw        string
	// tooBroad marks a stored rule that fails the breadth checks, for example
	// one brought in by an engagement import or saved before they existed. It
	// never matches, but still counts as a rule so the task does not fall back
	// to the permissive default.
	tooBroad bool
}

func (s *Store) loadTaskScopeRules(ctx context.Context, taskID int64) ([]scopeCheckRule, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT kind, COALESCE(domain,''), COALESCE(net::text,'')
		FROM task_scope WHERE task_id = $1 AND NOT pending`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scopeCheckRule
	for rows.Next() {
		var kind, domain, netStr string
		if err := rows.Scan(&kind, &domain, &netStr); err != nil {
			return nil, err
		}
		r := parseScopeCheckRule(kind, domain, netStr)
		if r != nil {
			out = append(out, *r)
		}
	}
	return out, rows.Err()
}

func (s *Store) loadCompanyScopeRules(ctx context.Context, taskID int64) ([]scopeCheckRule, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT kind, COALESCE(domain,''), COALESCE(net::text,'')
		FROM company_scope WHERE NOT pending AND company_id IN (`+scopeCompanyIDsSQL+`)`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scopeCheckRule
	for rows.Next() {
		var kind, domain, netStr string
		if err := rows.Scan(&kind, &domain, &netStr); err != nil {
			return nil, err
		}
		r := parseScopeCheckRule(kind, domain, netStr)
		if r != nil {
			out = append(out, *r)
		}
	}
	return out, rows.Err()
}

// companiesWithoutHostScope names the task's companies that contribute no
// enforceable rule, so IsInScope fails closed instead of treating them as absent.
func (s *Store) companiesWithoutHostScope(ctx context.Context, taskID int64) ([]string, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT c.name FROM companies c
		WHERE c.id IN (`+scopeCompanyIDsSQL+`)
		  AND NOT EXISTS (
			SELECT 1 FROM company_scope cs
			WHERE cs.company_id = c.id AND NOT cs.pending AND cs.kind IN ('domain','ip','cidr'))
		ORDER BY c.name`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func parseScopeCheckRule(kind, domain, netStr string) *scopeCheckRule {
	switch kind {
	case "root_domain", "subdomain", "domain":
		if domain != "" {
			if err := checkDomainBreadth(domain); err != nil {
				return skipBroadRule(domain, err)
			}
			d := hostname.ASCII(domain)
			return &scopeCheckRule{domain: d, registered: audit.RegisteredDomain(d), raw: domain}
		}
	case "ip", "cidr":
		if netStr != "" {
			p, err := netip.ParsePrefix(netStr)
			if err != nil {
				return nil
			}
			if err := checkPrefixBreadth(p); err != nil {
				return skipBroadRule(netStr, err)
			}
			if _, n, err := net.ParseCIDR(netStr); err == nil {
				return &scopeCheckRule{net: n, raw: netStr}
			}
		}
	}
	return nil
}

var warnedBroadRules sync.Map

func skipBroadRule(raw string, err error) *scopeCheckRule {
	if _, seen := warnedBroadRules.LoadOrStore(raw, true); !seen {
		slog.Warn("skipping stored scope rule", "rule", raw, "err", err)
	}
	return &scopeCheckRule{raw: raw, tooBroad: true}
}

func matchesDomain(target, rule string) bool {
	target = strings.ToLower(target)
	rule = strings.ToLower(rule)
	if base, ok := strings.CutPrefix(rule, "*."); ok {
		return strings.HasSuffix(target, "."+base)
	}
	if target == rule {
		return true
	}
	return strings.HasSuffix(target, "."+rule)
}

// extractScopeTarget is the host target names, as written, or a block of
// addresses as addrRange reads it; "" when target could be read as another host.
func extractScopeTarget(target string) string {
	target = strings.TrimSpace(target)
	if _, _, ok := addrRange(target); ok {
		return target
	}
	host, _ := targetHost(target)
	return host
}

// targetHost is the host s names, alone, as host:port or in a URL with or
// without its scheme, and whether the URL has user info. The host is "" when
// s could be read as another one, and may hold any character a URL allows and,
// after an address, any zone.
func targetHost(s string) (host string, user bool) {
	s = strings.TrimSpace(s)
	if _, err := netip.ParseAddr(s); err == nil {
		return s, false
	}
	var authority string
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		if !urlScheme.MatchString(scheme) {
			return "", false
		}
		authority = rest
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			authority = rest[:i]
		}
	} else {
		name, path, _ := strings.Cut(strings.TrimPrefix(s, "//"), "/")
		// nmap scans the whole block around name/24, which a zone can follow.
		bits, _, _ := strings.Cut(path, "%")
		if _, _, err := net.SplitHostPort(name); err != nil && bits != "" && strings.Trim(bits, "0123456789.:+") == "" {
			return "", false
		}
		// Without a scheme, user@host and lists such as a/x,b are not URLs.
		if strings.ContainsAny(name, "@?#") || strings.HasSuffix(name, ":") || strings.ContainsAny(path, `@,;\ `) {
			return "", false
		}
		authority = name
	}
	if strings.ContainsFunc(s, unicode.IsControl) || strings.Count(authority, "@") > 1 {
		return "", false
	}
	u, err := url.Parse("//" + authority)
	if err != nil || strings.Contains(u.Hostname(), ":") && !strings.Contains(authority, "[") {
		return "", false
	}
	return u.Hostname(), u.User != nil
}

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+-]*$`)
