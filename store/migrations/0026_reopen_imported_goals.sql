-- import_engagement used to keep the state abandoned of a goal, which now means
-- that the operator waived it. Nobody did on this server, so these are open.
UPDATE exploration_nodes
   SET state = 'open',
       payload = CASE WHEN jsonb_typeof(payload) = 'object'
                      THEN payload - ARRAY['waived_by', 'waive_reason', 'waived_at']
                      ELSE payload END
 WHERE kind = 'goal' AND state = 'abandoned';
