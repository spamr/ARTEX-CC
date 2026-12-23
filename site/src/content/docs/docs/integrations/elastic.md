---
title: Elastic
description: Ship the ARTEX audit log to Elasticsearch with Filebeat or Elastic Agent, and promote ARTEX alerts in Elastic Security.
sidebar:
  order: 11
---

:::caution[Preview]
Written against the [`artex.audit/v1` schema](/docs/audit-schema/). Routes here tail the JSONL files; anything under [Planned](#planned) is not built. See the [overview](/docs/integrations/).
:::

## Route 1: Filebeat or Elastic Agent, filestream with ndjson (recommended)

Filebeat writes each stream to its own data stream under `logs-*-*`, which picks up the built-in `ecs@mappings` template. The `ndjson` parser puts keys at the event root and `expand_keys` turns dotted keys into objects. The optional `rename` processors move the OTel names that differ from ECS (see [Field mappings](/docs/integrations/field-mappings/)), so Elastic Security content that expects `destination.*` works.

```yaml
filebeat.inputs:
  - type: filestream
    id: artex-target
    paths:
      - /artex/audit/target.jsonl
    index: "logs-artex.target-default"
    parsers:
      - ndjson:
          target: ""
          expand_keys: true
          add_error_key: true
          overwrite_keys: true
    processors:
      - timestamp:
          field: time
          layouts:
            - "2006-01-02T15:04:05.999999999Z07:00"
          test:
            - "2026-11-28T15:04:05.123456789Z"
      # Optional: ECS names for Elastic Security content. See the field mapping page.
      - rename:
          fields:
            - from: "server.port"
              to: "destination.port"
            - from: "http.request.body.size"
              to: "http.request.body.bytes"
            - from: "http.response.body.size"
              to: "http.response.body.bytes"
          ignore_missing: true
          fail_on_error: false
      # server.address is a host name or an IP address, and destination.ip rejects names.
      - if:
          network:
            server.address: ["0.0.0.0/0", "::/0"]
        then:
          - rename:
              fields:
                - from: "server.address"
                  to: "destination.ip"
              ignore_missing: true
              fail_on_error: false
        else:
          - rename:
              fields:
                - from: "server.address"
                  to: "destination.domain"
              ignore_missing: true
              fail_on_error: false
  - type: filestream
    id: artex-agent
    paths:
      - /artex/audit/agent.jsonl
    index: "logs-artex.agent-default"
    parsers:
      - ndjson:
          target: ""
          expand_keys: true
          add_error_key: true
          overwrite_keys: true
    processors:
      - timestamp:
          field: time
          layouts:
            - "2006-01-02T15:04:05.999999999Z07:00"
          test:
            - "2026-11-28T15:04:05.123456789Z"

# Global, so it applies to every input. Most of ARTEX's alerts are on the agent stream; scope.out, domain.new, dest.exfil, body.large and oob.unmatched are on the target stream.
# Lets Elastic Security's prebuilt External Alerts rule promote them.
processors:
  - add_fields:
      when:
        equals:
          event_name: "artex.alert"
      target: ""
      fields:
        event.kind: alert
        event.module: artex
        event.category: [intrusion_detection]

output.elasticsearch:
  hosts: ["${ES_HOSTS}"]
  api_key: "${ES_API_KEY}"
```

The Fleet equivalent is the "Custom Logs (Filestream)" integration with the same parser settings.

Give the shipper a narrow API key: cluster `monitor`, and `auto_configure` plus `create_doc` on `logs-artex.*-*`. Without `delete` or `index`, the shipper can only append, so the Elastic copy cannot be rewritten from the ARTEX host.

Retention: set `data_retention` on the data stream lifecycle, for example `7d` for `logs-artex.target-*` and less for an `anthropic` stream. ARTEX's own `ARTEX_AUDIT_RETENTION` (default `7d`) covers its local files only.

Name only the active files in `paths`: rotated generations (`target.jsonl.<UTC time>`, older ones `.gz`) must not match. Most of ARTEX's alerts arrive on the `artex-agent` input; `scope.out`, `domain.new`, `dest.exfil`, `body.large` and `oob.unmatched` arrive on `artex-target`, beside the traffic they are about.

## Detections

ARTEX's alerts can be promoted without writing rules: the prebuilt "External Alerts" rule picks up `event.kind: alert` records outside a few excluded modules. The global `add_fields` processor in the Filebeat config above sets `event.kind`, `event.module` and `event.category` on ARTEX's alert records for this. That includes `info` alerts such as `domain.new`; add an exception on `artex.alert.severity: info` to the rule to leave them out.

Rules of your own (KQL unless noted):

| Signal | Elastic rule |
|---|---|
| `audit.tamper` | `event_name:artex.alert and security_rule.name:audit.tamper` |
| `egress.scope_dns_moved` | `event_name:artex.alert and security_rule.name:egress.scope_dns_moved` |
| `scope.out` | `event_name:artex.alert and security_rule.name:scope.out` in `logs-artex.target-*`; add `and artex.policy_action:block` for refused requests only, or `and not artex.alert.severity:notice` to leave out [near misses](/docs/configuration/#near-misses) |
| `domain.new` | `event_name:artex.alert and security_rule.name:domain.new` in `logs-artex.target-*` |
| Out-of-scope traffic, independent of ARTEX's own alert | `event_name:(artex.http or artex.tunnel or artex.tcp) and artex.in_scope:false and artex.destination_class:other` in `logs-artex.target-*` |
| A registered domain not seen before, in scope or not | New terms on `artex.registered_domain` in `logs-artex.target-*`, history window `now-14d` |
| A stream went quiet | Observability custom threshold rule: Count with the KQL filter `event_name:artex.heartbeat` is below 1 over 5 minutes, grouped by `data_stream.dataset`, with "Alert me about the missing data" on, so a dataset that stops sending heartbeats raises a no-data alert. A grouped log threshold rule cannot catch this, since a group with no documents in the window never alerts |

## Planned

:::note[Not built yet]
ARTEX has no OTLP exporter or metrics endpoint today, and of the egress detectors below none is built. These notes describe what the issues propose.
:::

- **OTLP** ([#395](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/395)). Elastic Cloud Hosted and Serverless offer a managed OTLP endpoint, and self-managed Elasticsearch has an `/_otlp` endpoint that takes OTLP/HTTP protobuf only (logs support is in technical preview in 9.5). OTel-native storage keeps attributes under `attributes.*` and bypasses ingest pipelines; whether prebuilt Security rules behave the same on `logs-*.otel-*` streams is not documented, so Route 1 stays the safer choice for Security. An [OpenTelemetry Collector](/docs/integrations/opentelemetry-collector/) or EDOT in front can set `data_stream.dataset` from `artex.stream`.
- **Egress detectors** ([#373](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/373), [#377](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/377)). `secret.leak` alerts, alongside the `scope.out`, `domain.new`, `dest.exfil` and `body.large` alerts and `artex.in_scope` field that exist today. `secret.leak` would stay in ARTEX, since only ARTEX holds the stored credentials.
- **Metrics** ([#396](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/396)). The Elastic Agent Prometheus integration or EDOT's Prometheus receiver could scrape `/metrics`. ARTEX's server log goes to stderr, as plain text or with [`--log-format json`](/docs/configuration/#server-log) as JSON, which the container input can collect.

## Validation

- `filebeat test config` with Filebeat 9.5.6, placeholder host and key: "Config OK", including the `rename` processors and the global `add_fields` processor.
- A Filebeat run with a console output against `agent.jsonl` alert records: both got `event.kind: alert`, `event.module: artex` and the record time as `@timestamp`.
- A Filebeat run with a console output against the schema's golden fixtures for `target.jsonl`: host names went to `destination.domain`, IPv4 and IPv6 addresses to `destination.ip`.
- API key privileges, data stream lifecycle and the rule table were written from Elastic documentation only.
- Not run against a real cluster.
