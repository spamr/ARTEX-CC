package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// importedLists holds what the entries of a bundle list for one asset.
type importedLists struct {
	oldID        int64 // of the first entry
	entries      int
	technologies []string
	auth         []string
	params       []json.RawMessage // one value per entry that has any
}

// upsertImported does what insertAssetReturningID does with fillMissing, but adds
// the technologies, auth and params to lists for writeImportedLists. Rewriting
// them for every entry of one asset takes time and space that grow with the
// square of the entries.
func upsertImported(tx *sql.Tx, taskID, oldID int64, item AssetInput, lists map[int64]*importedLists) (int64, error) {
	extra, auth, err := splitAssetAuth(item.Extra)
	if err != nil {
		return 0, err
	}
	item.Extra = jsonbVisibleNUL(extra)
	var params json.RawMessage
	var m map[string]json.RawMessage
	if json.Unmarshal(item.Extra, &m) == nil && m["params"] != nil {
		params = m["params"]
		delete(m, "params")
		if item.Extra, err = json.Marshal(m); err != nil {
			return 0, err
		}
	}
	var technologies []string
	// What the database refuses stays in, so that the error names this entry.
	refused := item.Technologies == nil || strings.Contains(strings.Join(item.Technologies, ""), "\x00")
	if item.Type == AssetService && item.ServiceType == "http" && !refused {
		technologies, item.Technologies = item.Technologies, []string{}
	}
	id, err := upsertAsset(tx, taskID, item, true)
	if err != nil {
		return 0, err
	}
	l := lists[id]
	if l == nil {
		l = &importedLists{oldID: oldID}
		lists[id] = l
	}
	l.entries++
	l.technologies = append(l.technologies, technologies...)
	l.auth = append(l.auth, auth...)
	if params != nil {
		l.params = append(l.params, params)
	}
	return id, nil
}

// writeImportedLists gives an asset the lists that upserts of its entries, one
// after the other, would have left: those of a single entry as they are, those
// of several merged.
func (s *Store) writeImportedLists(tx *sql.Tx, taskID, id int64, l *importedLists) error {
	if len(l.technologies) > 0 {
		if _, err := tx.Exec(`
			UPDATE assets SET technologies = CASE WHEN $3 THEN (SELECT array_agg(DISTINCT t) FROM unnest($2::text[]) t) ELSE $2::text[] END
			WHERE id = $1`, id, stringArray(l.technologies), l.entries > 1); err != nil {
			return err
		}
	}
	if len(l.params) > 0 {
		params, err := json.Marshal(l.params)
		if err != nil {
			return err
		}
		// jsonb_path_query would be shorter, but takes quadratic time.
		const items = `(
			SELECT item, row_number() OVER (ORDER BY i, j)
			FROM jsonb_array_elements($2::jsonb) WITH ORDINALITY l(list, i),
			     jsonb_array_elements('[]'::jsonb || list) WITH ORDINALITY m(item, j))`
		if _, err := tx.Exec(`
			UPDATE assets SET extra = extra || jsonb_build_object('params', COALESCE(
			    CASE WHEN $3 THEN (SELECT jsonb_agg(item ORDER BY n) FROM (`+fmt.Sprintf(distinctParams, items)+`) entries) END, $2::jsonb->0))
			WHERE id = $1`, id, params, len(l.params) > 1); err != nil {
			return err
		}
	}
	return s.addAssetAuth(tx, taskID, id, l.auth)
}
