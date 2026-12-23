---
title: Vector
description: Tail ARTEX's audit JSONL files with Vector, route the streams and send them to Splunk, Datadog, Sentinel, Google SecOps, CloudWatch or a syslog SIEM.
sidebar:
  order: 2
---

:::caution[Preview]
Written against the [`artex.audit/v1` schema](/docs/audit-schema/). Routes here tail the JSONL files; anything under [Planned](#planned) is not built. See the [overview](/docs/integrations/).
:::

Vector has sinks for most backends on these pages, so one base config plus one sink file covers them. Vector loads several config files and merges them.

## Base: source, parse, route

```yaml
data_dir: /var/lib/vector

sources:
  artex_audit:
    type: file
    include:
      - /artex/audit/target.jsonl
      - /artex/audit/agent.jsonl
      - /artex/audit/anthropic.jsonl
    read_from: beginning

transforms:
  artex_parsed:
    type: remap
    inputs: [artex_audit]
    source: |
      . = parse_json!(string!(.message))
      .timestamp = parse_timestamp!(string!(."time"), format: "%+")

  artex_by_stream:
    type: route
    inputs: [artex_parsed]
    route:
      target: '."artex.stream" == "target"'
      agent: '."artex.stream" == "agent"'
      anthropic: '."artex.stream" == "anthropic"'

  artex_alerts:
    type: filter
    inputs: [artex_parsed]
    condition: '."event_name" == "artex.alert"'
```

`artex_by_stream.target`, `.agent` and `.anthropic` are the routed outputs; `artex_alerts` carries only ARTEX's alert records: `scope.out`, `domain.new`, `dest.exfil`, `body.large` and `oob.unmatched` from the `target` stream, the others from `agent`. Leave `anthropic` unconnected unless you mean to export it. Name only the active files: rotated generations (`target.jsonl.<UTC time>`, older ones `.gz`) must not match `include`.

## Sinks

Each vendor page shows its sink. They are collected here for reference.

Splunk HEC:

```yaml
sinks:
  splunk_target:
    type: splunk_hec_logs
    inputs: [artex_by_stream.target]
    endpoint: "${SPLUNK_HEC_URL}"
    default_token: "${SPLUNK_HEC_TOKEN}"
    index: artex
    sourcetype: "artex:target"
    encoding:
      codec: json
  splunk_agent:
    type: splunk_hec_logs
    inputs: [artex_by_stream.agent]
    endpoint: "${SPLUNK_HEC_URL}"
    default_token: "${SPLUNK_HEC_TOKEN}"
    index: artex
    sourcetype: "artex:agent"
    encoding:
      codec: json
```

Datadog:

```yaml
sinks:
  datadog:
    type: datadog_logs
    inputs: [artex_by_stream.target, artex_by_stream.agent]
    default_api_key: "${DD_API_KEY}"
    site: "${DD_SITE}"
    compression: gzip
```

Microsoft Sentinel (Logs Ingestion API). Azure column names cannot contain dots, so the transform flattens them:

```yaml
transforms:
  artex_flat_columns:
    type: remap
    inputs: [artex_by_stream.target, artex_by_stream.agent]
    source: |
      # Azure column names allow letters, digits and underscores only.
      . = map_keys(.) -> |key| { replace(key, ".", "_") }
      .TimeGenerated = del(.timestamp)

sinks:
  sentinel:
    type: azure_logs_ingestion
    inputs: [artex_flat_columns]
    endpoint: "${AZURE_DCE_URL}"
    dcr_immutable_id: "${AZURE_DCR_ID}"
    stream_name: "Custom-ArtexAudit_CL"
    auth:
      azure_credential_kind: client_secret_credential
      azure_tenant_id: "${AZURE_TENANT_ID}"
      azure_client_id: "${AZURE_CLIENT_ID}"
      azure_client_secret: "${AZURE_CLIENT_SECRET}"
```

Google SecOps:

```yaml
sinks:
  secops:
    type: gcp_chronicle_unstructured
    inputs: [artex_by_stream.target, artex_by_stream.agent]
    customer_id: "${SECOPS_CUSTOMER_ID}"
    credentials_path: /etc/vector/secops-sa.json
    log_type: "${SECOPS_LOG_TYPE}"
    region: us
    encoding:
      codec: json
```

AWS CloudWatch Logs, one log stream per ARTEX stream:

```yaml
sinks:
  cloudwatch:
    type: aws_cloudwatch_logs
    inputs: [artex_by_stream.target, artex_by_stream.agent]
    region: "${AWS_REGION}"
    group_name: /artex/audit
    stream_name: '{{ "artex.stream" }}'
    encoding:
      codec: json
```

Syslog with a CEF body, alerts only:

```yaml
transforms:
  artex_cef:
    type: remap
    inputs: [artex_alerts]
    source: |
      level = string(."artex.alert.severity") ?? "info"
      sev = if level == "critical" { "10" } else if level == "high" { "8" } else if level == "warning" { "5" } else if level == "notice" { "3" } else { "1" }
      cef = "CEF:0|ARTEX-CC|artex-cc|v1|" + (string(."security_rule.name") ?? "artex.alert") + "|ARTEX alert|" + sev +
        "|rt=" + (string(."time") ?? "") +
        " dhost=" + (string(."server.address") ?? "") +
        " suser=" + (string(."artex.identity") ?? "") +
        " cs1Label=category cs1=" + (string(."security_rule.category") ?? "")
      # RFC 5424 header, facility local0 (16), severity informational.
      . = {"message": "<134>1 " + (string(."time") ?? "-") + " artex-host artex-cc - artex-alert - " + cef}

sinks:
  legacy_siem:
    type: socket
    inputs: [artex_cef]
    mode: tcp
    address: "${SIEM_SYSLOG_ADDR}"
    framing:
      method: newline_delimited
    encoding:
      codec: text
```

Run with `vector --config base.yaml --config sink-splunk.yaml`.

## Environment variables in Vector 0.62

Vector 0.62.0 interpolates `${VAR}` in config files only when started with `--dangerously-allow-env-var-interpolation` (or `VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION`). Without it, the `${...}` placeholders above are read literally and validation fails with "invalid uri character". Either pass the flag or move the credentials to one of Vector's secret backends.

## ARTEX's own log

ARTEX's server log goes to stderr, as plain text or with [`--log-format json`](/docs/configuration/#server-log) as JSON. Collect it with the `docker_logs` or `journald` source if you want it next to the audit log.

## Planned

:::note[Not built yet]
ARTEX has no metrics endpoint today.
:::

With metrics ([#396](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/396)), Vector's `prometheus_scrape` source could read ARTEX's `/metrics` and forward it with your backend's metrics sink.

## Validation

- `vector validate --no-environment --dangerously-allow-env-var-interpolation base.yaml <sink>.yaml` with Vector 0.62.0, for each of the six sink files, using placeholder endpoints and credentials: all passed.
- The Sentinel flattening transform and the CEF transform were run against sample records with a console sink, and produced flat keys and an RFC 5424 line with a CEF body as shown. The CEF transform was re-run against an `egress.scope_dns_moved` and an `audit.tamper` record.
- `--no-environment` skips health checks, so no endpoint was contacted. Not run against a real backend.
