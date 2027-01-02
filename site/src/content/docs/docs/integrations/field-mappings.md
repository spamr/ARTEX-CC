---
title: Field mappings
description: How the artex.audit/v1 record fields map to ECS, Splunk CIM, OCSF, CrowdStrike CPS and Google SecOps UDM, and which fields have no counterpart.
sidebar:
  order: 30
---

ARTEX writes one set of names: OpenTelemetry semantic conventions where they exist and `artex.*` for everything else. It emits no alias fields, so rename in your shipper or parser, or at search time, when a backend expects another schema.

This page covers audit schema version `1.4`, the `artex.schema_version` on each record. A minor version only adds fields, events or values, so the tables also hold for earlier 1.x records. A test fails when the version above is out of date or a field in the JSON Schema is not listed here. It does not check that a mapping is right. See [Compatibility](/docs/audit-schema/#compatibility).

| Target | Version checked | Source |
|---|---|---|
| Elastic Common Schema | 9.6.0 | [elastic/ecs](https://github.com/elastic/ecs/tree/v9.6.0) |
| Splunk CIM | 8.9 | [Common Information Model](https://help.splunk.com/en/data-management/common-information-model/8.9/data-models/web) |
| OCSF | 1.3.0, with the differences in 1.10.0 | [schema.ocsf.io](https://schema.ocsf.io/1.3.0/) |
| CrowdStrike Parsing Standard | 1.2.0 | [CPS versions](https://developer.crowdstrike.com/ngsiem/cps/versions/) |
| Google SecOps UDM | Unversioned, page dated 2026-12-21 | [UDM field list](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) |

:::note
Field names, types and enum values were checked against these sources in December 2026. No mapping was run in a live backend.
:::

## Before you map

**Direction.** The client (`client.address`) is the source and the server (`server.address`) the destination. Request bytes and `artex.tcp.bytes_sent` go from client to server.

**Host or address.** `server.address` holds a host name or an IP address. Most schemas keep the two apart, so test the value first. `client.address` is always an IP address.

**Body sizes.** `http.request.body.size` and `http.response.body.size` count the body only, without headers. In a field meant for all traffic they undercount.

**Units.** `artex.duration_ns` is in nanoseconds. Only ECS and CPS use the same unit.

**Time.** On traffic records `time` is when the exchange, tunnel or TCP stream ended. The exception is an `artex.http` record for a WebSocket or SSE stream, which is written when the stream starts: its `time` and `artex.duration_ns` cover only the start, and it has no response size. A streamed `artex.model_request` is written when the stream ends, with its full duration, size and token counts. On `artex.tool_call`, `time` is when the call started.

**Identity.** `artex.identity` on proxy and SOCKS5 records is the claimed label of an [attribution tag](/docs/configuration/#attribution-tags), not an authenticated user. On `artex.tool_call` records and `audit.tamper` alerts it is verified. Keep `artex.attribution.identity_trust` beside any user field you fill from it.

**Blocked requests.** A request or connection the [scope policy](/docs/configuration/#scope-policy) blocks writes no traffic record. It raises a `scope.out` alert, and a `dest.exfil` alert as well when the host is a [known exfiltration service](/docs/configuration/#exfiltration-alerts), so count blocked requests from `scope.out` alone, at every severity, since a [near miss](/docs/configuration/#near-misses) is a `notice`. Both are [deduplicated](/docs/audit-schema/#alerts): for an hour after a record, repeats with the same key only raise `artex.alert.count`. One alert record can therefore stand for many blocked requests.

**Reserved fields.** Rows marked "reserved" name fields the schema declares but nothing emits yet.

### Severity

Map alerts from `artex.alert.severity`, which keeps five levels, not from the record's own severity.

| `artex.alert.severity` | ECS and CPS `event.severity` | CIM `severity` | OCSF `severity_id` | UDM `security_result.severity` |
|---|---|---|---|---|
| `info` | 10 | `informational` | 1 Informational | `INFORMATIONAL` |
| `notice` | 30 | `low` | 2 Low | `LOW` |
| `warning` | 50 | `medium` | 3 Medium | `MEDIUM` |
| `high` | 70 | `high` | 4 High | `HIGH` |
| `critical` | 90 | `critical` | 5 Critical | `CRITICAL` |

CPS fixes the ranges (1-19, 20-39, 40-59, 60-79, 80-100), and the numbers above sit in the middle of them. ECS leaves the scale to you, so the same numbers work there.

## Elastic Common Schema (ECS)

### Every record

| ARTEX | ECS | Notes |
|---|---|---|
| `time` | `@timestamp` | |
| `severity_text` | `log.level` | |
| `event_name` | `event.action` | |
| `body` | `message` | |
| `log.record.uid` | `event.id` | |
| `artex.seq` | `event.sequence` | |
| `artex.stream` | `event.dataset` | As `artex.<stream>`, with `event.module` set to `artex` |
| `trace_id`, `span_id` | `trace.id`, `span.id` | |
| `service.name`, `service.version` | Same names | |
| `service.instance.id` | `service.node.name` | Not `service.id`, which is the same for all nodes |
| `deployment.environment` | `service.environment` | |

Set the categorization fields from the event:

| Event | `event.kind` | `event.category` | `event.type` |
|---|---|---|---|
| `artex.http`, `artex.model_request` | `event` | `web` | `access` |
| `artex.tunnel`, `artex.tcp` | `event` | `network` | `connection`, `end` |
| `artex.oob` | `event` | `network` | `connection` |
| `artex.tool_call` | `event` | `api` | `change` when `artex.tool.mutating` is true, else `access` |
| `artex.alert` | `alert` | `intrusion_detection` | `denied` when `artex.policy_action` is `block` or `artex.egress.action` is `refused` or `dropped`, else `info` |
| `artex.claude_login` | `event` | `authentication` | `start` when the outcome is `started`, else `end`; `info` for `removed` |
| Others | `event` | | |

### HTTP and model requests

| ARTEX | ECS | Notes |
|---|---|---|
| `http.request.method`, `http.response.status_code` | Same names | |
| `http.request.body.size` | `http.request.body.bytes` | |
| `http.response.body.size` | `http.response.body.bytes` | |
| `url.full`, `url.scheme` | Same names | |
| `user_agent.original` | Same name | |
| `server.address` | `destination.address`, and `destination.domain` or `destination.ip` | `destination.ip` has type `ip` and rejects host names |
| `server.port` | `destination.port` | |
| `artex.registered_domain` | `destination.registered_domain` | |
| `client.address` | `source.address`, `source.ip` | |
| `artex.identity` | `user.name` | See [Identity](#before-you-map) |
| `artex.duration_ns` | `event.duration` | Both nanoseconds |
| `error.type` | Same name | |
| `artex.anthropic.request_id` | `http.request.id` | |
| `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.response.id` | Same names | The `gen_ai` fields are beta in ECS |
| `gen_ai.response.finish_reasons` | Same name | ECS types it `nested`, which takes objects. ARTEX writes an array of strings, which a `nested` mapping rejects, so map it as `keyword` |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens` | Same names | Input includes cached tokens in both |
| `gen_ai.usage.cache_creation.input_tokens` | `gen_ai.usage.cache_write.input_tokens` | Renamed |

ECS also has `server.address`, `server.port` and `client.address`, so you can keep the originals beside `destination.*` and `source.*`.

### Tunnels and TCP streams

The address, identity, duration and error rows above apply. Set `network.transport` to `tcp`, and `event.outcome` to `failure` when `error.type` is present.

| ARTEX | ECS | Notes |
|---|---|---|
| `artex.tcp.bytes_sent` | `source.bytes` | Source to destination |
| `artex.tcp.bytes_received` | `destination.bytes` | Destination to source |
| `artex.tunnel.bytes_sent`, `artex.tunnel.bytes_received` | `source.bytes`, `destination.bytes` | Reserved |

### Out-of-band callbacks

On `artex.oob` records and `oob.unmatched` alerts:

| ARTEX | ECS | Notes |
|---|---|---|
| `artex.oob.protocol` | `network.protocol` | |
| `artex.oob.source_ip` | `source.address`, `source.ip` | For `dns`, usually the target's resolver |

### Tool calls and sign-ins

| ARTEX | ECS | Notes |
|---|---|---|
| `gen_ai.tool.name`, `gen_ai.tool.call.id` | Same names | |
| `artex.claude_login.outcome` | `event.outcome` | `success` as is, `failure` and `timeout` as `failure`; leave the others unset |
| `error.message` | Same name | |

The identity, duration and `error.type` rows above apply too.

### Alerts

| ARTEX | ECS | Notes |
|---|---|---|
| `security_rule.name` | `rule.id`, `rule.name` | The detector code; ARTEX has no separate display name |
| `security_rule.description` | `rule.description` | |
| `security_rule.category` | `rule.category` | |
| `security_rule.version`, `security_rule.reference` | `rule.version`, `rule.reference` | Reserved |
| `artex.alert.severity` | `event.severity` | See [Severity](#severity) |
| `body` | `event.reason` | As well as `message` |
| `artex.alert.first_seen`, `artex.alert.last_seen` | `event.start`, `event.end` | |
| `artex.alert.sample_hosts` | `related.hosts` | |
| `artex.egress.address` | `destination.ip` | |
| `artex.egress.pinned_addresses` | `related.ip` | |

### No ECS counterpart

`artex.schema_version`, `artex.truncated`, `artex.exchange_id`, `artex.http.host_header`, `session.id`, `artex.policy_action`, `artex.scope_rule`, `artex.scope_rule_kind`, `artex.tcp.stream_id`, `artex.subject_event_id`, `artex.alert.count`, `artex.alert.correlation`, `artex.alert.related_event_ids`, `artex.egress.action`, and the fields in [No counterpart in any schema](#no-counterpart-in-any-schema). Keep them under their own names. `gen_ai.conversation.id` is close to `session.id`, but the stdio session id can be stale after `/clear`.

## Splunk CIM

CIM applies at search time, through field aliases and tags. The add-on files on the [Splunk](/docs/integrations/splunk/) page set only part of what follows: the main Web fields, `user`, and `app` on alerts. Add the rest, such as the CIM severity, the signature fields, the durations and the Network Traffic tags, if your content needs them.

### Web: `artex.http`, `artex.model_request`

Tags: `web` and `proxy`.

| ARTEX | CIM Web | Notes |
|---|---|---|
| `time` | `_time` | |
| `http.request.method` | `http_method` | |
| `url.full` | `url` | |
| `http.response.status_code` | `status` | A string in CIM |
| `server.address` | `dest` | Also `dest_ip` when it is an address |
| `server.port` | `dest_port` | |
| `client.address` | `src`, `src_ip` | |
| `http.request.body.size` | `bytes_out` | Body only |
| `http.response.body.size` | `bytes_in` | Body only; `bytes` is the sum of the two |
| `user_agent.original` | `http_user_agent` | |
| `artex.http.host_header` | `site` | |
| `artex.identity` | `user` | |
| `artex.duration_ns` | `duration` | Milliseconds here: divide by 1,000,000 |

Set `action` to `allowed` and `vendor_product` to a constant such as `ARTEX`. Splunk does not say from whose side `bytes_in` and `bytes_out` are counted in this model. This page counts from the client's side. `app` is the application the server hosts, not the product that logged the request, so do not set it to ARTEX.

### Network Traffic: `artex.tunnel`, `artex.tcp`

Tags: `network` and `communicate`.

| ARTEX | CIM All_Traffic | Notes |
|---|---|---|
| `time` | `_time` | |
| `server.address` | `dest` | Also `dest_ip` when it is an address |
| `server.port` | `dest_port` | |
| `client.address` | `src`, `src_ip` | |
| `artex.tcp.bytes_sent` | `bytes_out` | |
| `artex.tcp.bytes_received` | `bytes_in` | `bytes` is the sum of the two |
| `artex.tunnel.bytes_sent`, `artex.tunnel.bytes_received` | `bytes_out`, `bytes_in` | Reserved |
| `artex.tcp.stream_id` | `flow_id` | |
| `artex.scope_rule` | `rule` | |
| `artex.identity` | `user` | |
| `artex.duration_ns` | `duration` | Seconds here: divide by 1,000,000,000 |

CIM defines `bytes_out` as what the reporting device transmitted and `bytes_in` as what it received. ARTEX relays both ways, so either reading is possible. This page counts from the client's side, with `bytes_out` going to the target. That is our choice, not Splunk's.

Set `transport` to `tcp`, `vendor_product` as above, and `action` to `allowed` when `error.type` is absent. `app` is the application protocol here, which ARTEX does not record for these events.

### Network Traffic: `artex.oob`

Tags: `network` and `communicate`. ARTEX does not record which server the callback reached, so there is no `dest`.

| ARTEX | CIM All_Traffic | Notes |
|---|---|---|
| `artex.oob.protocol` | `app` | |
| `artex.oob.source_ip` | `src`, `src_ip` | On an `oob.unmatched` alert, only `src` |

### Alerts: `artex.alert`

Tag: `alert`.

| ARTEX | CIM Alerts | Notes |
|---|---|---|
| `time` | `_time` | |
| `log.record.uid` | `id` | |
| `security_rule.name` | `signature_id` | |
| `security_rule.description` | `signature` | |
| `body` | `description` | |
| `artex.alert.severity` | `severity` | See [Severity](#severity); CIM accepts only its five values |
| `service.name` | `app` | |
| `server.address` | `dest` | |
| `client.address` | `src` | |
| `artex.identity` | `user`, `user_name` | |

Set `type` to `alert`.

### No CIM counterpart

None of the three models covers tool calls, sign-ins or the audit log's own records. In these models there is no field for:

- Any record: `severity_text`, `event_name`, `trace_id`, `span_id`, `artex.seq`, `artex.schema_version`, `artex.stream`, `artex.truncated`, `service.version`, `service.instance.id`, `deployment.environment`, `session.id`.
- Traffic: `url.scheme`, `artex.registered_domain`, `artex.exchange_id`, `error.type`, `error.message`, `artex.policy_action`, `artex.scope_rule_kind`, `artex.anthropic.request_id`.
- Models and tools: `gen_ai.operation.name`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.cache_creation.input_tokens`.
- Alerts: `security_rule.category`, `security_rule.version`, `security_rule.reference`, `artex.subject_event_id`, `artex.alert.count`, `artex.alert.first_seen`, `artex.alert.last_seen`, `artex.alert.correlation`, `artex.alert.related_event_ids`, `artex.alert.sample_hosts`, `artex.egress.address`, `artex.egress.pinned_addresses`, `artex.egress.action`.
- Sign-ins: `artex.claude_login.outcome`.
- The fields in [No counterpart in any schema](#no-counterpart-in-any-schema).

They stay searchable under their own names.

## OCSF

The tables use OCSF 1.3.0, because some data lakes stop there: Amazon Security Lake [accepts 1.3 and earlier](https://docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html) from custom sources. "Later" notes say what changes in newer versions, up to 1.10.0.

| Event | Class | `category_uid` | `activity_id` |
|---|---|---|---|
| `artex.http`, `artex.model_request` | HTTP Activity, 4002 | 4 | From the method: 1 Connect, 2 Delete, 3 Get, 4 Head, 5 Options, 6 Post, 7 Put, 8 Trace, otherwise 99 with the method in `activity_name`. Later: 9 Patch from 1.6 |
| `artex.tunnel`, `artex.tcp` | Network Activity, 4001 | 4 | 2 Close, or 4 Fail when `error.type` is present |
| `artex.alert` | Detection Finding, 2004 | 2 | 1 Create |
| `artex.tool_call` | API Activity, 6003 | 6 | 2 Read when `artex.tool.mutating` is false, else 99 Other |

`type_uid` is `class_uid * 100 + activity_id`. HTTP Activity requires `http_response` in 1.3, so map an `artex.model_request` that got no response to Network Activity, 4 Fail.

### Every record

| ARTEX | OCSF | Notes |
|---|---|---|
| `time` | `time`, `metadata.original_time` | `time` is milliseconds since the epoch; `metadata.original_time` is a string and keeps the nanoseconds |
| `severity_text` | `severity_id`, `metadata.log_level` | `severity_id` is required: `INFO` is 1 Informational, `WARN` 2 Low. For alerts use [Severity](#severity) |
| `event_name` | `metadata.event_code` | |
| `body` | `message` | |
| `log.record.uid` | `metadata.uid` | Later: also `metadata.original_event_uid`, from 1.7 |
| `artex.seq` | `metadata.sequence` | |
| `artex.stream` | `metadata.log_name` | |
| `artex.schema_version` | `metadata.log_version` | `metadata.version` is the OCSF version |
| `service.name`, `service.version` | `metadata.product.name`, `metadata.product.version` | `metadata.product.vendor_name` is required: use `ARTEX` |
| `trace_id` | `metadata.correlation_uid` | Later: `trace.uid` on 4002 and 6003, with the `trace` profile |
| `artex.identity` | `actor.user.name` | In 1.3, `actor` on 4001, 4002 and 2004 needs the `host` profile |
| `artex.duration_ns` | `duration` | Milliseconds: divide by 1,000,000. From 1.9 `duration` is only for aggregated events, so leave it out |

List every profile you use in `metadata.profiles`.

### HTTP Activity (4002)

| ARTEX | OCSF | Notes |
|---|---|---|
| `http.request.method` | `http_request.http_method` | |
| `url.full` | `http_request.url.url_string` | |
| `url.scheme` | `http_request.url.scheme` | |
| `user_agent.original` | `http_request.user_agent` | |
| `artex.exchange_id` | `http_request.uid` | |
| `artex.http.host_header` | `http_request.http_headers` | As the header `Host` |
| `artex.anthropic.request_id` | `http_request.uid` | Instead of the exchange id on `artex.model_request` |
| `http.response.status_code` | `http_response.code` | |
| `http.request.body.size` | `traffic.bytes_out` | Body only. Later: use `http_request.body_length`, from 1.4 |
| `http.response.body.size` | `traffic.bytes_in` | Body only. Later: use `http_response.body_length`, from 1.4 |
| `server.address` | `dst_endpoint.hostname` or `dst_endpoint.ip` | |
| `server.port` | `dst_endpoint.port` | |
| `artex.registered_domain` | `dst_endpoint.domain` | |
| `client.address` | `src_endpoint.ip` | |
| `error.type` | `status_code` | |

From 1.9, the `ai_operation` profile adds model fields for `artex.model_request`:

| ARTEX | OCSF 1.9 and later | Notes |
|---|---|---|
| `gen_ai.provider.name` | `ai_model.ai_provider` | |
| `gen_ai.response.model`, else `gen_ai.request.model` | `ai_model.name` | |
| `gen_ai.usage.input_tokens` | `message_context.prompt_tokens` | |
| `gen_ai.usage.output_tokens` | `message_context.completion_tokens` | `message_context` needs `application` or `service` as well |

### Network Activity (4001)

The endpoint rows of HTTP Activity apply. Set `status_id` to 2 Failure when `error.type` is present, else 1 Success, and `connection_info.protocol_name` to `tcp`. `connection_info.direction_id` is required with that object: ARTEX does not record it, so use 0 Unknown or set it from your own network.

| ARTEX | OCSF | Notes |
|---|---|---|
| `artex.tcp.bytes_sent` | `traffic.bytes_out` | Later: `traffic.data_bytes_out`, since 1.10 defines `bytes_out` as IP packet bytes |
| `artex.tcp.bytes_received` | `traffic.bytes_in` | Later: `traffic.data_bytes_in`, for the same reason |
| `artex.tunnel.bytes_sent`, `artex.tunnel.bytes_received` | `traffic.bytes_out`, `traffic.bytes_in` | Reserved |
| `artex.tcp.stream_id` | `connection_info.uid` | |
| `error.type` | `status_code` | |

### Scope fields (4001, 4002, 2004)

These need the `security_control` profile, which requires `action_id` in 1.3. Leave the profile off a record that has neither `artex.policy_action` nor `artex.egress.action`.

| ARTEX | OCSF | Notes |
|---|---|---|
| `artex.policy_action` | `action_id`, `disposition_id` | `observe`: 1 Allowed, 17 Logged. `flag`: 1 Allowed, 19 Alert. `block`: 2 Denied, 2 Blocked. Later: 3 Observed, from 1.4, fits `observe` and `flag` better than 1 |
| `artex.egress.action` | `action_id`, `disposition_id` | `refused` and `dropped`: 2 Denied, 2 Blocked. `allowed`: 1 Allowed, 19 Alert. `proxy_only`: 0 Unknown, with the ARTEX value kept in `unmapped` |
| `artex.scope_rule` | `firewall_rule.name` | A loose fit: OCSF 1.3 describes a firewall rule |
| `artex.scope_rule_kind` | `firewall_rule.type` | |

### Detection Finding (2004)

| ARTEX | OCSF | Notes |
|---|---|---|
| `log.record.uid` | `finding_info.uid` | Required, as well as `metadata.uid` |
| `security_rule.name` | `finding_info.analytic.uid`, `finding_info.analytic.name` | `finding_info.analytic.type_id` is required: 1 Rule |
| `security_rule.description` | `finding_info.title`, `finding_info.analytic.desc` | `title` is required in 1.3 |
| `security_rule.category` | `finding_info.analytic.category` | |
| `security_rule.version` | `finding_info.analytic.version` | Reserved |
| `body` | `finding_info.desc` | As well as `message` |
| `artex.alert.severity` | `severity_id` | See [Severity](#severity) |
| `artex.alert.count` | `count` | |
| `artex.alert.first_seen` | `finding_info.first_seen_time`, `start_time` | Milliseconds since the epoch |
| `artex.alert.last_seen` | `finding_info.last_seen_time`, `end_time` | Milliseconds since the epoch |
| `artex.subject_event_id`, `artex.alert.related_event_ids` | `finding_info.related_events[].uid` | Must equal the other event's `metadata.uid` |
| `artex.alert.correlation` | `finding_info.related_analytics[].uid` | With `type_id` 1 Rule |
| `server.address` | `evidences[].dst_endpoint.hostname` or `evidences[].dst_endpoint.ip` | |
| `server.port` | `evidences[].dst_endpoint.port` | |
| `artex.egress.address` | `evidences[].dst_endpoint.ip` | |
| `artex.registered_domain` | `evidences[].dst_endpoint.domain` | |
| `client.address`, `artex.oob.source_ip` | `evidences[].src_endpoint.ip` | |
| `gen_ai.tool.name` | `evidences[].api.operation` | On `audit.tamper` |
| `error.type`, `error.message` | `status_code`, `status_detail` | |

`status_id` on a finding is its review state, not success or failure: use 1 New.

### API Activity (6003)

| ARTEX | OCSF | Notes |
|---|---|---|
| `gen_ai.tool.name` | `api.operation` | |
| `gen_ai.tool.call.id` | `api.request.uid` | |
| `session.id` | `actor.session.uid` | |
| `error.type` | `status_code`, `api.response.error` | With `status_id` 2 Failure |

The class requires `src_endpoint`, and a tool call record has no client address. Fill it with the name of the ARTEX host. It also requires `actor` with at least one member. A call has neither `artex.identity` nor `session.id` when it comes over HTTP without a verified identity, so set `actor.app_name` to a constant such as `MCP client` (`actor.application.name` from 1.9).

### No OCSF counterpart

`span_id`, `artex.truncated` (`metadata.is_truncated` from 1.6), `service.instance.id`, `deployment.environment`, `gen_ai.operation.name`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.cache_creation.input_tokens`, `security_rule.reference`, `artex.alert.sample_hosts`, `artex.egress.pinned_addresses`, `artex.oob.protocol`, and the fields in [No counterpart in any schema](#no-counterpart-in-any-schema). Put them in `unmapped`. In 1.3 to 1.8 the model fields go there too.

`artex.oob`, `artex.claude_login`, `artex.heartbeat`, `artex.audit_config` and `artex.audit_pruned` are not mapped here, so `artex.claude_login.outcome` has no counterpart either.

## CrowdStrike CPS

CPS 1.2.0 follows ECS 9.x, so the names are the ECS ones, with these rules on top:

- Keep every original field under `Vendor.`, also when you copy it to an ECS field: `server.address` becomes `Vendor.server.address` and `destination.domain`.
- Set `Vendor`, `event.module`, `event.dataset`, `event.kind`, `ecs.version`, `Cps.version` and `observer.type`. These are tags, as is `event.outcome`, which is set only when an event has an outcome. Set `Parser.version` too, which is not a tag.
- `event.category` and `event.type` are arrays, written with `array:append()`.
- Set `event.kind` to `alert` only when `event.category`, `event.type` and `event.severity` are set as well.
- `*.address`, `*.domain`, `event.module`, `event.dataset` and `Vendor` are lowercased.
- `@timestamp` is a Unix timestamp.

`penetration-testing` and `proxy` are both on CrowdStrike's list of `observer.type` values. Use the [ECS table](#every-record) for `event.kind`, `event.category` and `event.type`.

### Every record

| ARTEX | CPS |
|---|---|
| `time` | `@timestamp` |
| `severity_text` | `log.level` |
| `event_name` | `event.action` |
| `body` | `message` |
| `log.record.uid` | `event.id` |
| `artex.seq` | `event.sequence` |
| `artex.stream` | `event.dataset`, as `artex.<stream>` |
| `trace_id`, `span_id` | `trace.id`, `span.id` |
| `service.name`, `service.version` | Same names |
| `service.instance.id` | `service.node.name` |
| `deployment.environment` | `service.environment` |

### Traffic, callbacks, model requests, tool calls and sign-ins

| ARTEX | CPS |
|---|---|
| `http.request.method`, `http.response.status_code`, `url.full`, `url.scheme`, `user_agent.original` | Same names |
| `http.request.body.size`, `http.response.body.size` | `http.request.body.bytes`, `http.response.body.bytes` |
| `server.address` | `destination.address`, and `destination.domain` or `destination.ip` |
| `server.port` | `destination.port` |
| `artex.registered_domain` | `destination.registered_domain` |
| `client.address` | `source.address`, `source.ip` |
| `artex.identity` | `user.name` |
| `artex.duration_ns` | `event.duration` |
| `error.type`, `error.message` | Same names |
| `artex.tcp.bytes_sent`, `artex.tcp.bytes_received` | `source.bytes`, `destination.bytes` |
| `artex.tunnel.bytes_sent`, `artex.tunnel.bytes_received` (reserved) | `source.bytes`, `destination.bytes` |
| `artex.anthropic.request_id` | `http.request.id` |
| `artex.oob.protocol` | `network.protocol` |
| `artex.oob.source_ip` | `source.address`, `source.ip` |
| `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.tool.name`, `gen_ai.tool.call.id` | Same names |
| `gen_ai.usage.cache_creation.input_tokens` | `gen_ai.usage.cache_write.input_tokens` |
| `artex.claude_login.outcome` | `event.outcome`: `success` as is, `failure` and `timeout` as `failure`; leave the others unset |

For `artex.tunnel` and `artex.tcp`, set `network.transport` to `tcp`, and `event.outcome` to `failure` when `error.type` is present.

### Alerts

| ARTEX | CPS |
|---|---|
| `security_rule.name` | `rule.id`, `rule.name` |
| `security_rule.description`, `security_rule.category` | `rule.description`, `rule.category` |
| `security_rule.version`, `security_rule.reference` (reserved) | `rule.version`, `rule.reference` |
| `artex.alert.severity` | `event.severity`, 1 to 100, see [Severity](#severity) |
| `body` | `event.reason` |
| `artex.alert.first_seen`, `artex.alert.last_seen` | `event.start`, `event.end` |
| `artex.alert.sample_hosts` | `related.hosts` |
| `artex.egress.address` | `destination.ip` |
| `artex.egress.pinned_addresses` | `related.ip` |

### No CPS counterpart

These exist only under `Vendor.`, for example `Vendor.artex.policy_action`: `artex.schema_version`, `artex.truncated`, `artex.exchange_id`, `artex.http.host_header`, `session.id`, `artex.policy_action`, `artex.scope_rule`, `artex.scope_rule_kind`, `artex.tcp.stream_id`, `artex.subject_event_id`, `artex.alert.count`, `artex.alert.correlation`, `artex.alert.related_event_ids`, `artex.egress.action`, and the fields in [No counterpart in any schema](#no-counterpart-in-any-schema).

## Google SecOps UDM

| Event | `metadata.event_type` |
|---|---|
| `artex.http`, `artex.model_request` | `NETWORK_HTTP` |
| `artex.tunnel`, `artex.tcp` | `NETWORK_CONNECTION` |
| `artex.heartbeat` | `STATUS_HEARTBEAT`, which requires a machine identifier in `principal`: add the name of the ARTEX host |
| Others | `GENERIC_EVENT` |

### Every record

| ARTEX | UDM | Notes |
|---|---|---|
| `time` | `metadata.event_timestamp` | |
| `severity_text` | `metadata.product_log_level` | `WARN` becomes `WARNING` |
| `event_name` | `metadata.product_event_type` | |
| `body` | `metadata.description` | At most 1024 bytes |
| `log.record.uid` | `metadata.product_log_id` | |
| `service.name`, `service.version` | `metadata.product_name`, `metadata.product_version` | Set `metadata.vendor_name` to `ARTEX` |
| `artex.identity` | `principal.user.userid` | See [Identity](#before-you-map) |

### HTTP, model requests, tunnels and TCP streams

| ARTEX | UDM | Notes |
|---|---|---|
| `http.request.method` | `network.http.method` | |
| `http.response.status_code` | `network.http.response_code` | |
| `user_agent.original` | `network.http.user_agent` | |
| `url.full` | `target.url` | |
| `url.scheme` | `network.application_protocol` | `HTTP` or `HTTPS`; for WebSockets, `ws` is `HTTP` and `wss` `HTTPS` |
| `server.address` | `target.hostname` or `target.ip` | |
| `server.port` | `target.port` | |
| `artex.registered_domain` | `target.domain.name` | |
| `client.address` | `principal.ip` | |
| `http.request.body.size` | `network.sent_bytes` | Body only |
| `http.response.body.size` | `network.received_bytes` | Body only |
| `artex.tcp.bytes_sent`, `artex.tcp.bytes_received` | `network.sent_bytes`, `network.received_bytes` | |
| `artex.tunnel.bytes_sent`, `artex.tunnel.bytes_received` | `network.sent_bytes`, `network.received_bytes` | Reserved |
| `artex.tcp.stream_id` | `network.session_id` | |
| `artex.duration_ns` | `network.session_duration` | Split into `seconds` and `nanos` |
| `artex.policy_action` | `security_result.action`, `security_result.action_details` | `observe` and `flag` are `ALLOW`, `block` is `BLOCK`; keep the ARTEX value in `action_details` |
| `artex.scope_rule` | `security_result.rule_name` | |
| `gen_ai.provider.name` | `target.ai.software.vendor_name` | With `target.ai.type` `MODEL` |
| `gen_ai.response.model`, else `gen_ai.request.model` | `target.ai.software.name` | |

Set `network.ip_protocol` to `TCP`; `NETWORK_HTTP` requires it with the method and application protocol. Google does not define the side `sent_bytes` is counted from; the table takes the principal's. Its usage guide says to leave `hostname` out when a URL is present, but its own `NETWORK_HTTP` example sets both.

### Out-of-band callbacks

On `artex.oob` records and `oob.unmatched` alerts:

| ARTEX | UDM | Notes |
|---|---|---|
| `artex.oob.protocol` | `network.application_protocol` | `DNS`, `HTTP`, `HTTPS` or `SMTP` |
| `artex.oob.source_ip` | `principal.ip` | |

### Tool calls

| ARTEX | UDM | Notes |
|---|---|---|
| `gen_ai.tool.name` | `target.ai.product_object_id` | With `target.ai.type` `TOOL` |
| `session.id` | `principal.ai.session_id` | With `principal.ai.type` `AGENT` |

### Alerts

The address rows above apply, and so does the tool row on `audit.tamper`.

| ARTEX | UDM | Notes |
|---|---|---|
| `security_rule.name` | `security_result.rule_id` | |
| `security_rule.description` | `security_result.summary` | |
| `body` | `security_result.description` | As well as `metadata.description` |
| `security_rule.category` | `security_result.category_details` | `security_result.category` takes only Google's values; `POLICY_VIOLATION` fits `scope`, except on `domain.new`, whose host is in scope; `DATA_EXFILTRATION` fits `exfil` |
| `security_rule.version` | `security_result.rule_version` | Reserved |
| `artex.alert.severity` | `security_result.severity`, `security_result.severity_details` | See [Severity](#severity); keep the ARTEX value in `severity_details` |
| `artex.policy_action`, `artex.egress.action` | `security_result.action`, `security_result.action_details` | `refused` and `dropped` are `BLOCK`, `allowed` is `ALLOW`; for `proxy_only` set only `action_details` |
| `artex.egress.address` | `target.ip` | |
| `artex.alert.sample_hosts` | `about.hostname` or `about.ip` | One `about` entry per host |
| `artex.egress.pinned_addresses` | `about.ip` | |

Set `security_result.alert_state` to `ALERTING`.

### No UDM counterpart

- Any record: `trace_id`, `span_id`, `artex.seq`, `artex.schema_version`, `artex.stream`, `artex.truncated`, `service.instance.id`, `deployment.environment`, `error.type`, `error.message`.
- Traffic and models: `artex.exchange_id`, `artex.http.host_header`, `artex.scope_rule_kind`, `artex.anthropic.request_id`, `gen_ai.operation.name`, `gen_ai.tool.call.id`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.cache_creation.input_tokens`.
- Alerts: `security_rule.reference`, `artex.subject_event_id`, `artex.alert.count`, `artex.alert.first_seen`, `artex.alert.last_seen`, `artex.alert.correlation`, `artex.alert.related_event_ids`.
- Sign-ins: `artex.claude_login.outcome`.
- The fields in [No counterpart in any schema](#no-counterpart-in-any-schema).

Put them in `additional`, keyed by the ARTEX name.

## No counterpart in any schema

Keep these under their own names, or in the target's place for unmapped fields.

- **Record:** `severity_number` (the OpenTelemetry scale; use `severity_text`), `service.namespace`, `artex.engagement_id`.
- **Attribution:** `artex.attribution.*_source`, `artex.attribution.*_trust`, `mcp.session.id`, `artex.task_id`, `artex.intent_id`, `artex.exploration_id`.
- **Traffic:** `url.template` (the path with ids replaced, so not a real path), `artex.in_scope`, `artex.destination_class`, `artex.tunnel.reason`, `artex.tcp.truncated`.
- **Out-of-band callbacks:** `artex.oob.interaction_id`, `artex.oob.matched`, `artex.oob.subdomain`.
- **Models and tools:** `artex.anthropic.refusal_category`, `artex.time_to_first_token_ns`, `artex.prompt.hmac`, `artex.tool.mutating`, `artex.tool.args_hmac`.
- **Alerts:** `artex.alert.distinct_hosts`, `artex.egress.reason`, `artex.egress.chain`, `artex.egress.details`, `artex.egress.occurrences`, `artex.traffic.host`, `artex.traffic.deleted`, `artex.traffic.kept`, `artex.traffic.deleted_tcp_streams`, `artex.traffic.kept_tcp_streams`.
- **Heartbeat:** `artex.heartbeat.interval_s`, `artex.heartbeat.uptime_s`, `artex.heartbeat.events_total`, `artex.heartbeat.dropped_total`, `artex.heartbeat.write_errors_total`.
- **Audit log:** `artex.audit_config.hash`, `artex.audit_config.retention_s`, `artex.audit_config.max_bytes`, `artex.audit_pruned.store`, `artex.audit_pruned.before`, `artex.audit_pruned.records`, `artex.audit_pruned.files`, `artex.audit_pruned.body_files`, `artex.audit_pruned.bytes`, `artex.audit_pruned.oldest_kept`.
- **Sign-ins:** `artex.claude_login.account_id`, `artex.claude_login.label`, `artex.claude_login.method`, `artex.claude_login.mode`, `artex.claude_login.kind`.
- **Reserved:** `agent_id`, `parent_agent_id`, `artex.signals`, `artex.hook.event_name`, `artex.hook.decision`, `artex.hook.command_hmac`.

Agent ids are per-run Claude Code ids. Do not map them to `gen_ai.agent.id`, which names a stable agent, or to ECS `agent.*`, which names the shipper.
