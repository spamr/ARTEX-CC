---
title: Datadog
description: Send the ARTEX audit log to Datadog with the Agent or Vector.
sidebar:
  order: 14
---

:::caution[Preview]
Written against the [`artex.audit/v1` schema](/docs/audit-schema/). Routes here tail the JSONL files; anything under [Planned](#planned) is not built. See the [overview](/docs/integrations/).
:::

## Route 1: Datadog Agent tailing the files

Enable log collection (`logs_enabled: true` in `datadog.yaml`), then add `conf.d/artex.d/conf.yaml`:

```yaml
logs:
  - type: file
    path: /opt/artex/data/audit/target.jsonl
    service: artex-cc
    source: artex
    tags: ["artex_stream:target"]
  - type: file
    path: /opt/artex/data/audit/agent.jsonl
    service: artex-cc
    source: artex
    tags: ["artex_stream:agent"]
```

Each line must end with a newline, or the Agent waits for it indefinitely; ARTEX ends each one, and ends a line cut by a full disk when it writes the next. JSON lines are parsed into attributes automatically. Add a pipeline date remapper on `time`, a status remapper on `severity_text` and a message remapper on `body`, so the record's own fields are used. Name only the active files: rotated generations (`target.jsonl.<UTC time>`, older ones `.gz`) must not match `path`.

Datadog drops log timestamps more than 18 hours old, so a long replay after an outage loses records on the Datadog side; the local files keep them.

## Route 2: Vector

```yaml
sinks:
  datadog:
    type: datadog_logs
    inputs: [artex_by_stream.target, artex_by_stream.agent]
    default_api_key: "${DD_API_KEY}"
    site: "${DD_SITE}"
    compression: gzip
```

Use with the [Vector base config](/docs/integrations/vector/).

## Detections

Create a log monitor or a Cloud SIEM rule on `service:artex-cc @event_name:artex.alert`, grouped by `@security_rule.name` and `@artex.identity`. A second log monitor on `service:artex-cc @event_name:artex.heartbeat`, grouped by `@artex.stream` and alerting when the count over 5 minutes is below 1, catches a writer or shipper that stopped. Datadog's standard attributes use different names (`http.url_details.host`, `network.bytes_written`); remap in a pipeline if you want them, see [Field mappings](/docs/integrations/field-mappings/).

## Planned

:::note[Not built yet]
ARTEX has no OTLP exporter or metrics endpoint today. These notes describe what the issues propose.
:::

- **Agentless OTLP** ([#395](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/395)). Datadog accepts OTLP logs over HTTP with protobuf and a `dd-api-key` header, and rejects request bodies over 5.1 MiB. Datadog recommends an Agent or Collector in production.
- **Metrics** ([#396](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/396)). The Agent's OpenMetrics check could scrape ARTEX's `/metrics`; OTLP metrics to Datadog would need delta temporality.

## Validation

- Vector sink: `vector validate` 0.62.0 passed, see [Vector](/docs/integrations/vector/).
- The Agent config and monitor queries were written from Datadog documentation only. Nothing was sent to Datadog.
