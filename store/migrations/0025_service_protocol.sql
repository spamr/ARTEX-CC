-- TCP and UDP on one port are two services, also when they share a name. The
-- protocol is '' when none of the three is stored, as in serviceProto.
DROP INDEX IF EXISTS uq_av2_service_other;
CREATE UNIQUE INDEX uq_av2_service_other
    ON assets(task_id, COALESCE(domain,''), COALESCE(ip,''), port, service_name,
        (CASE WHEN lower(btrim(extra->>'proto', E' \t\n\r')) IN ('tcp','udp','sctp') THEN lower(btrim(extra->>'proto', E' \t\n\r')) ELSE '' END))
    WHERE type = 'service' AND service_type = 'other';
