package store

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type Company struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	NKey      string    `json:"nkey"`
	Logo      string    `json:"logo"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ScopeRule struct {
	ID           int64     `json:"id"`
	CompanyID    int64     `json:"company_id"`
	Kind         string    `json:"kind"`
	Domain       string    `json:"domain,omitempty"`
	Net          string    `json:"net,omitempty"`
	Value        string    `json:"value,omitempty"`
	Raw          string    `json:"raw"`
	Reason       string    `json:"reason,omitempty"`
	Pending      bool      `json:"pending,omitempty"`
	AutoApproved bool      `json:"auto_approved,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

func companyNKey(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(name))), " ")
}

// ListCompanies returns the companies the task names in its scope, pending
// entries included, was created for or has assets of, with how many.
func (s *Store) ListCompanies(ctx context.Context, taskID int64) ([]tools.Company, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT c.id, c.name,
			COALESCE((SELECT COUNT(*) FROM assets a WHERE a.company_id = c.id AND a.task_id = $1), 0),
			COALESCE(
				(SELECT array_agg(COALESCE(cs.domain, cs.net::text, cs.value, cs.raw))
				 FROM company_scope cs WHERE cs.company_id = c.id AND NOT cs.pending),
				'{}'::text[]
			)
		FROM companies c
		WHERE c.id IN (`+engagementCompanies+` UNION SELECT company_id FROM assets WHERE task_id = $1)
		ORDER BY c.name`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.Company
	for rows.Next() {
		var c tools.Company
		var scope stringArray
		if err := rows.Scan(&c.ID, &c.Name, &c.AssetCount, &scope); err != nil {
			return nil, err
		}
		c.Scope = []string(scope)
		if c.Scope == nil {
			c.Scope = []string{}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetOrCreateCompany(ctx context.Context, name, logo string) (int64, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, fmt.Errorf("company name is required")
	}
	nkey := companyNKey(name)
	if _, err := s.ExecContext(ctx,
		`INSERT INTO companies(name, nkey, logo) VALUES ($1, $2, NULLIF($3,'')) ON CONFLICT (nkey) DO UPDATE SET logo = COALESCE(NULLIF(EXCLUDED.logo,''), companies.logo)`,
		name, nkey, logo); err != nil {
		return 0, err
	}
	var id int64
	err := s.QueryRowContext(ctx, `SELECT id FROM companies WHERE nkey = $1`, nkey).Scan(&id)
	return id, err
}

// AddCompanyScope records an agent's scope lines for a company. While a task's
// scope names the company, and always without SetFirstScopeCallWhole, its new
// domain, IP and CIDR lines are pending until the operator approves them, or
// enforced and marked auto_approved when only the engagement that opted in to
// agent scope auto-approve names the company. pending counts the lines that
// wait, those already waiting included.
func (s *Store) AddCompanyScope(ctx context.Context, companyID int64, lines []string, reason string) (added, pending, invalid int, errors []string, err error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := tx.QueryRowContext(ctx, `SELECT id FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID).Scan(&companyID); err != nil {
		return 0, 0, 0, nil, err
	}
	hold, auto, err := s.companyScopeApproval(ctx, tx, companyID)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		kind := classifyScopeLine(line)
		parsed, parseErr := ParseScopeLine(kind, line)
		if parseErr != nil {
			invalid++
			errors = append(errors, fmt.Sprintf("%s: %v", line, parseErr))
			continue
		}

		var res sql.Result
		var insertErr error
		switch parsed.Kind {
		case "domain":
			res, insertErr = tx.ExecContext(ctx, `
				INSERT INTO company_scope(company_id, kind, domain, raw, reason, pending, auto_approved)
				VALUES ($1, $2, $3, $4, NULLIF($5,''), $6, $7)
				ON CONFLICT (company_id, domain) DO NOTHING`,
				companyID, parsed.Kind, parsed.Domain, line, reason, hold, auto)
		case "ip", "cidr":
			res, insertErr = tx.ExecContext(ctx, `
				INSERT INTO company_scope(company_id, kind, net, raw, reason, pending, auto_approved)
				VALUES ($1, $2, $3::cidr, $4, NULLIF($5,''), $6, $7)
				ON CONFLICT (company_id, net) DO NOTHING`,
				companyID, parsed.Kind, parsed.Net, line, reason, hold, auto)
		case "keyword":
			res, insertErr = tx.ExecContext(ctx, `
				INSERT INTO company_scope(company_id, kind, value, raw, reason)
				VALUES ($1, $2, $3, $4, NULLIF($5,''))
				ON CONFLICT (company_id, kind, value) WHERE kind IN ('icp','keyword') DO NOTHING`,
				companyID, parsed.Kind, parsed.Value, line, reason)
		default:
			invalid++
			errors = append(errors, fmt.Sprintf("%s: unsupported kind %s", line, parsed.Kind))
			continue
		}
		if insertErr != nil {
			return added, pending, invalid, errors, insertErr
		}
		added++
		if parsed.Kind == "keyword" {
			continue
		}
		waits := hold
		if n, _ := res.RowsAffected(); n == 0 {
			if err := tx.QueryRowContext(ctx,
				`SELECT pending FROM company_scope WHERE company_id = $1 AND (domain = $2 OR net = $3::cidr)`,
				companyID, nilIfEmpty(parsed.Domain), nilIfEmpty(parsed.Net)).Scan(&waits); err != nil {
				return added, pending, invalid, errors, err
			}
		}
		if waits {
			pending++
		}
	}
	return added, pending, invalid, errors, tx.Commit()
}

func classifyScopeLine(line string) string {
	line = strings.TrimSpace(line)
	if _, _, err := net.ParseCIDR(line); err == nil {
		return "cidr"
	}
	if ipRuleNet(line) != "" {
		return "ip"
	}
	if !strings.ContainsAny(line, " \t") && (strings.Contains(line, ".") || strings.Contains(line, "://")) {
		return "domain"
	}
	return "keyword"
}

func (s *Store) ListCompanyScope(companyID int64) ([]ScopeRule, error) {
	rows, err := s.Query(`
		SELECT id, company_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), raw, COALESCE(reason,''), pending, auto_approved, created_at
		FROM company_scope WHERE company_id = $1 ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeRule
	for rows.Next() {
		var r ScopeRule
		if err := rows.Scan(&r.ID, &r.CompanyID, &r.Kind, &r.Domain, &r.Net, &r.Value, &r.Raw, &r.Reason, &r.Pending, &r.AutoApproved, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func ParseScopeLine(kind, value string) (*ScopeRule, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, fmt.Errorf("scope value is required")
	}
	r := &ScopeRule{Kind: kind, Raw: value}
	switch kind {
	case "domain":
		d := domainRuleHost(value)
		if d == "" {
			return nil, fmt.Errorf("invalid domain: %s (give a domain such as example.com, a wildcard such as *.example.com, or a URL)", value)
		}
		if err := checkDomainRule(d); err != nil {
			return nil, err
		}
		r.Domain = d
	case "ip":
		r.Net = ipRuleNet(value)
		if r.Net == "" {
			return nil, fmt.Errorf("invalid IP: %s", value)
		}
	case "cidr":
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR: %s", value)
		}
		if err := checkPrefixBreadth(p); err != nil {
			return nil, err
		}
		r.Net = value
	case "icp", "keyword":
		r.Value = value
	default:
		return nil, fmt.Errorf("unsupported scope kind: %s", kind)
	}
	return r, nil
}
