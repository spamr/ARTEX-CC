-- import_engagement used to store a payload of null and target change dates of
-- infinity as given, on which tools fail. A change with an infinite
-- restored_at stays restored.
UPDATE exploration_nodes SET payload = '{}' WHERE payload = 'null'::jsonb;
UPDATE target_changes
   SET created_at  = CASE WHEN NOT isfinite(created_at) THEN now() ELSE created_at END,
       restored_at = CASE WHEN NOT isfinite(restored_at) THEN now() ELSE restored_at END
 WHERE NOT isfinite(created_at) OR NOT isfinite(restored_at);
