-- TCP and UDP on one port are two services, also when they share a name. One
-- without a protocol counts as TCP, as in serviceProto.
DROP INDEX IF EXISTS uq_av2_service_other;
CREATE UNIQUE INDEX uq_av2_service_other
    ON assets(task_id, COALESCE(domain,''), COALESCE(ip,''), port, service_name,
        COALESCE(substring(lower(extra->>'proto') FROM '^[ \t\n\r]*(tcp|udp|sctp)[ \t\n\r]*$'), 'tcp'))
    WHERE type = 'service' AND service_type = 'other';
