# Connection activity logs

[Documentation](README.md) · [简体中文](../zh-cn/activity-logs.md) · [Features](features.md)

Connection activity logs audit actual connections through tunnel mappings. They record the business connection lifecycle and security-group decisions and complement the runtime **Active Links** snapshot. An active link disappears when it closes, while activity logs retain recent history according to the retention policy.

## Troubleshoot a live connection

Search the server console or System Logs by tunnel name, peer address or connection ID. Security group decisions include the scope, group name, rule priority and result. Public HTTP requests also report the WAF inspection stage, decision and matching rule. The WAF can still reject an individual request after a work connection opens. The client console reports enrollment, connections, configuration acknowledgments and heartbeat statistics.

Management request entries show the method, route template, status and duration. Frequent communication events are aggregated by category. Console details are separate from file logging. Process logs rotate at the UTC date boundary or at 100 MiB. The archive worker retains the latest 30 compressed files and checks the limit hourly when idle. Connection activity records follow the separate retention policy below.

## Process log format

Process logs retain events that explain a business outcome. Each business event identifies the `actor`, `location`, `operation`, and `outcome`, then adds a tunnel, connection, rule, protocol, or duration when needed. Actors are `client`, `tunnel business`, `user`, or `system`. Locations use source/target IP and port, listener ports, or management route templates. Outcomes use `success`, `failure`, `allowed`, `blocked`, `retrying`, or `incomplete`.

Fields use stable key-value output. `runtime_event` is an internal routing field and is omitted from operator-facing text. Passwords, tokens, private keys, request bodies, complete headers, and raw third-party responses must never be logged. Periodic heartbeats, resource samples, and counters are summarized or emitted only on failure, rather than producing one business-looking line per poll.

Example:

```text
INFO actor="visitor" source="77.239.124.188:39808" location="50013" operation="access company-41dev-ssh" outcome="blocked" rule="foreign-ip/1"
INFO actor="client" location="control channel" operation="apply mapping" outcome="success" revision=42 duration_ms=18
WARN actor="system" location="DNS provider" operation="update record" outcome="retrying" reason="resolution timeout"
```

## Recorded data

| Category | Fields |
| --- | --- |
| Source | Source IP, source port, source address, country, region, operator, and ASN. GeoX fills location data asynchronously. An address that is absent from the configured data remains unknown. |
| Tunnel business | Tunnel name and ID, mapping path, ingress protocol, provider, visitor, public entry, and the target client or server-direct target. |
| Timeline | Start, establishment, and disconnect times, plus the duration. A denied request has no establishment time. |
| Transfer | Bytes in each direction and total bytes. UDP records datagram counts in each direction. Tunnel forwards general network traffic, so the console presents byte counts instead of treating every transfer as a file. |
| Result | Connection status, close reason, security action, matched security group, rule index, and rule content. Allowed records can be establishing, connected, or closed. Denied requests are marked blocked. |

When a security group rejects a request before establishment, the server still writes a blocked record. It retains the source, time, tunnel, and matched rule. Establishment remains empty and transfer counters are zero. An allowed connection enters the establishment and forwarding phases, and its final times, duration, counters, and reason are completed when it closes.

## Query activity logs

Open **Tunnel Mappings → Activity Logs**. Filters can be combined for:

- An exact source IP or a CIDR range such as `192.168.0.0/16`.
- Start and end times for the request or disconnect. The server stores UTC and the console displays the selected local time zone.
- Tunnel business, mapping path, ingress protocol, provider, visitor, target type, and connection status.
- Security action (allow or deny), security group, and matched rule.

Open a record to see its complete timeline and transfer counters. Country, region, operator, and ASN may appear after the connection is stored because GeoX enrichment is asynchronous. Results are always filtered by the signed-in account's mapping permissions. Changing query parameters cannot expose another account's source addresses.

## Connections through a security group

Open **Security Groups → Activity** and select a group to list every allowed connection and denied request evaluated by that group. Each row shows the source IP, matched rule, allow or deny result, tunnel business, client or server-direct target, start time, and final status. The security-group activity view supports source IP, CIDR, time range, security action, and tunnel filters.

## Retention and cleanup

System administrators can open **System → System Settings → Activity Logs** and set the retention period in days. The default is `30` days. The server periodically deletes connection records older than the configured period based on their disconnect time. A connection that is still establishing or forwarding is retained until it closes. Cleanup failures are written to the server log and retried on the next run.

Reducing the period does not remove historical data already included in a backup. Protect backups that contain activity logs according to the system retention and access-control requirements. Activity logs can contain public source addresses, so restrict export, backup, and troubleshooting access and avoid placing full addresses in public tickets or notification bodies.

## Management API

The management API provides paginated activity-log lists, single-record details, and security-group queries. Query requests accept a source IP or CIDR, time range, mapping, security action, and status filters and return the same fields as the console detail view. Use the current running contract from `GET /api/v1/openapi.json` for exact paths, pagination fields, and permissions. The API never returns activity records outside the signed-in account's resource scope.
