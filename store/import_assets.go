package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
)

// importedLists holds the lists one or more bundle entries give for an asset.
type importedLists struct {
	oldID        int64
	entries      int
	technologies []string
	auth         []string
	params       []json.RawMessage
}

// preparedImportAsset is a bundle entry with its lists taken out.
type preparedImportAsset struct {
	key           string
	input         AssetInput
	lists         importedLists
	url           string
	companyID     int64
	companySource string
}

// importAssets writes the assets of a bundle. With repeated entries the lists
// of each asset are written once at the end; otherwise the per-entry upsert
// runs unchanged.
func (s *Store) importAssets(ctx context.Context, tx *sql.Tx, taskID int64, companyIDs map[int64]int64, assets []map[string]any) (map[int64]int64, []string, error) {
	prepared := make([]preparedImportAsset, 0, len(assets))
	seen, repeated := make(map[string]bool, len(assets)), false
	for _, a := range assets {
		input := exportMapToAssetInput(a)
		p := preparedImportAsset{url: input.URL, companyID: companyIDs[exportMapInt64(a, "company_id")]}
		if p.companyID > 0 {
			p.companySource = exportMapString(a, "company_source")
		}
		lists, err := takeAssetLists(&input)
		key, kerr := json.Marshal(input)
		if err != nil || kerr != nil {
			return s.importAssetsEach(ctx, tx, taskID, companyIDs, assets)
		}
		// The JSON leaves out an empty list as well as a null one, which is refused.
		p.key, p.input, p.lists = fmt.Sprintf("%t %s", input.Technologies == nil, key), input, lists
		p.lists.oldID = exportMapInt64(a, "id")
		repeated = repeated || seen[p.key]
		seen[p.key] = true
		prepared = append(prepared, p)
	}
	if !repeated {
		return s.importAssetsEach(ctx, tx, taskID, companyIDs, assets)
	}
	ids := map[int64]int64{}
	lists := map[int64]*importedLists{}
	written, settled, lastSub := map[string]int64{}, map[string]bool{}, map[string]string{}
	urls, order := []string(nil), []int64(nil)
	for i := range prepared {
		p := &prepared[i]
		urls = append(urls, p.url)
		// The first upsert inserts and the second updates, which can still fill a
		// column. From then on an identical entry changes nothing.
		id, known := written[p.key]
		upsert := !settled[p.key]
		if p.input.Type == AssetSubdomain {
			// Which row a subdomain entry belongs to depends on earlier entries;
			// only an identical entry right after one for the same domain is safe.
			domain := DomainKey(p.input.Domain)
			upsert = upsert || lastSub[domain] != p.key
			lastSub[domain] = p.key
		} else if p.input.Type == AssetService && p.input.Port == nil && p.input.ServiceType != "http" {
			// No unique index matches a NULL port: this makes a new asset.
			upsert = true
		}
		if upsert {
			var err error
			if id, err = upsertAsset(tx, taskID, p.input, true); err != nil {
				return nil, nil, fmt.Errorf("import asset (old id %d): %w", p.lists.oldID, err)
			}
			written[p.key], settled[p.key] = id, known
		}
		if p.lists.oldID > 0 {
			ids[p.lists.oldID] = id
		}
		all := lists[id]
		if all == nil {
			all = &importedLists{oldID: p.lists.oldID}
			lists[id] = all
			order = append(order, id)
		}
		all.entries++
		all.technologies = append(all.technologies, p.lists.technologies...)
		all.auth = append(all.auth, p.lists.auth...)
		all.params = append(all.params, p.lists.params...)
		if p.companyID > 0 {
			if err := importAssetCompany(ctx, tx, p.companyID, p.companySource, id, p.lists.oldID); err != nil {
				return nil, nil, err
			}
		}
	}
	for _, id := range order {
		if err := s.writeImportedLists(ctx, tx, taskID, id, lists[id]); err != nil {
			return nil, nil, fmt.Errorf("import asset (old id %d): %w", lists[id].oldID, err)
		}
	}
	return ids, urls, nil
}

// importAssetsEach is the per-entry upsert for a bundle with no repeated entry.
func (s *Store) importAssetsEach(ctx context.Context, tx *sql.Tx, taskID int64, companyIDs map[int64]int64, assets []map[string]any) (map[int64]int64, []string, error) {
	ids, urls := map[int64]int64{}, []string(nil)
	for _, a := range assets {
		oldID, input := exportMapInt64(a, "id"), exportMapToAssetInput(a)
		id, err := s.insertAssetReturningID(tx, taskID, input, true)
		if err != nil {
			return nil, nil, fmt.Errorf("import asset (old id %d): %w", oldID, err)
		}
		if oldID > 0 {
			ids[oldID] = id
		}
		if companyID := companyIDs[exportMapInt64(a, "company_id")]; companyID > 0 {
			if err := importAssetCompany(ctx, tx, companyID, exportMapString(a, "company_source"), id, oldID); err != nil {
				return nil, nil, err
			}
		}
		urls = append(urls, input.URL)
	}
	return ids, urls, nil
}

func importAssetCompany(ctx context.Context, tx *sql.Tx, companyID int64, source string, id, oldID int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE assets SET company_id = $1, company_source = COALESCE(NULLIF($2, ''), 'explicit'), extra = extra - 'unverified_company_id' WHERE id = $3 AND company_id IS NULL`, companyID, source, id)
	if err != nil {
		return fmt.Errorf("import asset company (old id %d): %w", oldID, err)
	}
	return nil
}

// takeAssetLists moves the lists of input into l; a null technologies list stays in for the database to refuse.
func takeAssetLists(input *AssetInput) (importedLists, error) {
	var l importedLists
	extra, auth, err := splitAssetAuth(input.Extra)
	if err != nil {
		return l, err
	}
	l.auth = auth
	input.Extra = jsonbVisibleNUL(extra)
	var m map[string]json.RawMessage
	if json.Unmarshal(input.Extra, &m) == nil && m["params"] != nil {
		l.params = []json.RawMessage{m["params"]}
		delete(m, "params")
		if input.Extra, err = json.Marshal(m); err != nil {
			return l, err
		}
	}
	if input.Type == AssetService && input.ServiceType == "http" && input.Technologies != nil {
		l.technologies = slices.Clone(input.Technologies)
		input.Technologies = []string{}
	}
	return l, nil
}

// writeImportedLists writes the lists of one asset with upsertAsset's expressions: technologies once or sorted distinct, params raw or merged, auth through addAssetAuth.
func (s *Store) writeImportedLists(ctx context.Context, tx *sql.Tx, taskID, id int64, l *importedLists) error {
	if len(l.technologies) > 0 {
		value := `$2::text[]`
		if l.entries > 1 {
			value = `(SELECT array_agg(DISTINCT t) FROM unnest($2::text[]) t)`
		}
		if _, err := tx.ExecContext(ctx, `UPDATE assets SET technologies = `+value+` WHERE id = $1`, id, stringArray(l.technologies)); err != nil {
			return err
		}
	}
	if len(l.params) > 0 {
		first := []byte(l.params[0])
		all := first
		if len(l.params) > 1 {
			var items []json.RawMessage
			for _, p := range l.params {
				list := []json.RawMessage{p}
				var arr []json.RawMessage
				if json.Unmarshal(p, &arr) == nil {
					list = arr
				}
				items = append(items, list...)
			}
			var err error
			if all, err = json.Marshal(items); err != nil {
				return err
			}
		}
		merged := fmt.Sprintf(mergedParamsSQL, `NULLIF($3::jsonb, 'null')`)
		if _, err := tx.ExecContext(ctx, `UPDATE assets SET extra = extra || jsonb_build_object('params', CASE WHEN $2 THEN $3::jsonb ELSE COALESCE((`+merged+`), $4::jsonb) END) WHERE id = $1`, id, len(l.params) == 1, all, first); err != nil {
			return err
		}
	}
	return s.addAssetAuth(tx, taskID, id, l.auth)
}
