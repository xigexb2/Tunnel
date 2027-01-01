# Management API

[Documentation](README.md) · [简体中文](../zh-cn/management-api.md) · [Enrollment guide](setup.md)

## Get the API contract {#openapi-contract}

The server's management listener serves the running build's OpenAPI 3.1 contract at `GET /api/v1/openapi.json`. Use the frontend Nginx HTTPS address in browsers and scripts. Within a trusted network, you can also use HTTP on gateway port `9650/TCP`. This endpoint can be read directly.

With the matching server binary, export the same contract offline. The following command works in a POSIX shell or PowerShell 7.

```sh
./server export-openapi > openapi.json
```

On Windows, use `./server.exe`. The contract's `servers[0].url` is `/api/v1`, so a path such as `/clients` resolves to `GET /api/v1/clients` and other methods listed for that path. Initial device enrollment uses a separate HTTP/3 endpoint on `9650/UDP`. See the enrollment guide for its setup.

## Login sessions and permissions {#authentication}

| Use case | Request |
| --- | --- |
| Management console and API | Send the `xigexb_session` cookie after signing in. Write operations with a request guard also require `X-Xigexb-Request: 1`. |
| System administration | The `admin` account manages user accounts, User role grants, GeoX, system download proxies, and backups. |
| Sensitive operations | Confirm with a code when two-factor authentication is enabled. Other accounts confirm with the current password. The API also enforces account permissions and resource ownership. |

The administrator can read the User role configuration with `GET /api/v1/role-permissions`. The role details report `default_enabled` as `false`, and the role starts with no grants. To update the role, send `enabled`, `grants`, and the `revision` you read with `PUT /api/v1/role-permissions/user`. While the role is disabled, users cannot sign in or use existing sessions. Each account has its own independent switch.

An account with client read permission can use a saved session to list the clients it can access. The following command reads an existing cookie file. Restrict access to that file to the account running the command.

```sh
curl --fail-with-body --cookie ./session.cookies 'https://console.example.com/api/v1/clients'
```

## Dynamic DNS and DNS credentials

Store provider secrets under **Resources → DNS credentials**. Dynamic DNS tasks, SSL certificate issuance, and domain renewal policies can reference the same credential within one account. Lists return metadata only. Supply the secrets again when editing a credential. Subsequent jobs read the updated values.

- Use `GET /ddns/credentials` to list the account's credentials. Send `credential_id`, `provider`, and the [provider-specific `credentials` fields](reference.md#acme-validation-and-credentials) to `POST /ddns/credentials`. Omit `revision` on creation and send the last revision string on update. The ID and provider are fixed. Duplicate IDs and stale writes return 409.
- Use `DELETE /ddns/credentials/{id}` to delete a credential. If a dynamic DNS task, SSL certificate issuance configuration, or domain renewal policy still references it, the server returns 409. Remove or replace those references first.

## Business routes

Use `GET /api/v1/public-routes/ports` for the account's available shared ports and `GET /api/v1/public-routes` for routes and listener status. Send `config` to `POST /api/v1/public-routes` to create a route. Send `config` and the current `revision` to `PUT /api/v1/public-routes/{id}` to update it.

[Web Reverse Proxy](reference.md#web-reverse-proxy) uses `config.kind: "http"`. Set the upstream protocols in `target` and `backends[].target`. Select [Server direct](reference.md#server-direct) with `config.provider: "server"`. Regular users with resource configuration permissions can manage authorized routes. Administrators register domains and upload certificates. The browser [converts Nginx and Pingora YAML files](examples.md#import-and-export-web-routes) locally and submits structured configuration when saving.

### Port resource runtime states

Administrators can page through port resources with `GET /api/v1/port-resources/entries`. The `occupation` query parameter accepts `available`, `allocated`, `used`, `occupied`, `tcp`, `udp`, and `free`. The `usage`, `tcp_usage`, and `udp_usage` fields report mutually exclusive runtime states.

| State | Meaning |
| --- | --- |
| `available` | The port is not assigned to a tunnel business and can currently be bound. |
| `allocated` | The port is assigned to a tunnel business, but Tunnel is not listening yet. |
| `used` | Tunnel itself is currently listening on the port. |
| `occupied` | The port cannot be bound because another program is using it. |

When a port has different protocol states, `usage` aggregates them in this order: `occupied`, `used`, `allocated`, then `available`. Use `tcp_usage` and `udp_usage` for protocol-specific states. The contract permits `udp_usage` to be `null`.

## Business certificates and renewal

Administrators can manage standalone SSL certificates and renewal policies for registered domains. Find **Global Issuance Settings** and **Domain renewal and history** under **Resources → SSL Certificates**. The certificate field in **Domain Management** only selects an optional association. All paths below use the `/api/v1` prefix.

| Method and path | Purpose |
| --- | --- |
| `GET /public-certificates` | Each entry in `items` includes [certificate status](acme.md#certificate-status-and-renewal-time) in `status`. The expiration time `expires_at` and scheduled renewal time `renewal_at` are Unix timestamps in seconds, or `null` when unavailable. |
| `POST /public-certificates` | Create a certificate with `name`, `owner`, `source`, and `enabled`. Choose `manual` for uploads or `acme` for automatic issuance. |
| `PUT /public-certificates/{id}` | Send `name`, `enabled`, the original `source`, and the current `revision`. The owner and type are fixed. Disabling blocks new associations while existing domains continue to use the certificate. |
| `PUT /public-certificates/{id}/material` | For `manual` only. Send the [full PEM chain](examples.md#upload-and-download) as `certificate_pem`, the matching unencrypted PEM key as `private_key_pem`, and the current `revision`. Returns `id`, `fingerprint`, and expiration time `expires_at`. |
| `POST /public-certificates/{id}/verify-domains` | Submit 1–100 names in `{"domains":["app.example.com","www.example.com"]}`. The response contains the current certificate’s `fingerprint` and an `items` array with a `domain` and two booleans, `matched` and `exact`, for each entry. |
| `POST /public-certificates/{id}/download` | Submit the listed `fingerprint` and the current account’s `password` or two-factor `code` through the encrypted credential challenge. Returns an [`application/gzip` certificate archive](examples.md#upload-and-download). |
| `GET /public-certificates/{id}/issuance` | Administrators can read issuance settings and job status for an `acme` certificate. The selected credential ID is in `config.credential_id`. |
| `GET /public-certificates/{id}/issuance/credentials` | List DNS-01 credentials available to the certificate owner. |
| `PUT /public-certificates/{id}/issuance` | Submit ordered `domains` (1–100 names, primary first), `provider`, `enabled`, `email`, `renew_before_days` and `revision` (initially 0). For DNS-01 include `dns_provider` and `credential_id`. Saving places no order. |
| `POST /public-certificates/{id}/issuance/run` | Submit only the saved `revision` to start issuance and subsequent automatic renewal. |
| `PUT /public-domains/{host}/certificate-binding` | Send `expected_certificate_id` for the previous association and `certificate_id` for the replacement. Set `certificate_id` to `null` to unbind. |
| `GET /public-domains/{host}/renewal` | Read issuer availability (`available`) and the domain’s `policy`. The selected credential ID is in `policy.credential_id`. |
| `GET /public-domains/{host}/renewal/credentials` | List DNS-01 credentials available to the domain owner. |
| `GET /public-domains/{host}/renewal/logs` | Requires renewal policy read access. The `items` include Unix timestamps in seconds, actual issuer, provider, domain count, algorithm, stage, issuance and [cleanup results](acme.md#issuance-logs-and-txt-cleanup), reason, and next attempt. Logs omit raw ACME responses, credentials, commands, and challenge tokens. |
| `PUT /public-domains/{host}/renewal` | Use `revision: 0` for initial setup and the current revision for updates. |
| `POST /public-domains/{host}/renewal/run` | Submit the current `revision` to schedule issuance for an enabled policy. An active request or the 5-minute cooldown may return 429. |
| `DELETE /public-domains/{host}/renewal?revision={revision}` | Delete the policy and its credential reference. The shared credential remains available. |
| `GET /public-domains/{host}/certificate/history` | List up to 5 historical entries, newest first, excluding the current certificate. |
| `POST /public-domain-certificates/fullchain` | Submit `host` and the certificate `fingerprint` to download `fullchain.pem`. |
| `POST /public-domain-certificates/private-key` | Use the encrypted challenge flow to submit `host`, `fingerprint`, and the administrator’s current `password` or two-factor `code`. The download is `privkey.key`. |

A domain can remain unbound. When binding or replacing a certificate, the server checks that the current certificate is valid, belongs to the same account, and covers the domain. Uploaded replacements and newly issued certificates must cover every associated domain. Labels and pending order names do not establish coverage.

For standalone SSL certificate downloads, first check that `downloadable` is `true` and `fingerprint` is present. If the certificate changes, the download returns 409. Refresh the list and confirm the new fingerprint.

[Domain verification](acme.md#verify-certificate-domains) checks the certificate identified by the returned fingerprint without starting an ACME challenge or order. An explicit SAN entry for the queried name returns `exact: true`. A wildcard match returns `matched: true` with `exact: false`. An uncovered name returns `matched: false`.

The per-domain full chain and private key download endpoints select the current certificate by default. To select a historical entry, include `historical: true` and its fingerprint. These endpoints only expose business certificates. Tunnel root CA and device identity material remain separate. If a changed certificate causes a fingerprint conflict, refresh the metadata and verify the selection before downloading.

Manage the global issuer with `GET /api/v1/acme-settings` and `PUT /api/v1/acme-settings`. A domain’s `options` can specify the key source, algorithm, DNS settings, and an issuer override. [Advanced options and EAB rules](acme.md#management-api-example)

`authority.proxy_id` is optional and references an HTTP, HTTPS, SOCKS5, or SOCKS5H proxy registered under **System → Proxy Configuration**. Leave it empty for a direct connection. The proxy is used only for server requests to the ACME authority. HTTP-01 still requires direct public access to the challenge path. A domain-level `options.authority.proxy_id` can override the global selection.

`options.max_retries` limits [automatic retries](acme.md#automatic-retries) after the initial attempt, from 0 to 10 with a default of 5. An exhausted policy returns `status` of `exhausted` and `next_attempt_at` of `null`. After the cooldown, `POST /api/v1/public-domains/{host}/renewal/run` starts a new round.

For initial HTTP-01 issuance, send the following to `PUT /api/v1/public-domains/app.example.com/renewal`. Replace the example host and contact email.

```json
{
  "provider": "http01",
  "email": "ops@example.com",
  "enabled": true,
  "renew_before_days": 10,
  "revision": 0
}
```

Both DNS-01 credential lists return `items` with a `credential_id` and a `provider` per entry. Use the provider name returned by that list. The following examples show the top-level fields for a Cloudflare credential named `office-dns`.

| Configuration | `provider` | `dns_provider` | `credential_id` |
| --- | --- | --- | --- |
| SSL certificate issuance with DNS-01 | `"dns01"` | `"cloudflare"` | `"office-dns"` |
| Domain renewal with DNS-01 | `"cloudflare"` | Omit | `"office-dns"` |
| HTTP-01 for either endpoint | `"http01"` | Omit | Omit |

Neither issuance nor renewal accepts a `credentials` object. Existing DNS-01 configurations with embedded encrypted secrets can still run and return a null `credential_id`. Select a shared credential the next time you save a DNS-01 configuration.

Both standalone SSL certificate issuance and domain renewal use `renew_before_days` for the renewal lead time (2–60 days, default 10). Existing one-day domain policies keep their value until edited. Choose 2–60 days when saving again. The separate `public_domain_certificate_expiry` alert uses `policy.certificate_expiry_days` (1–90 days, default 14). [Console instructions](examples.md#deploy-business-certificates)

## Target health checks and alert rules

This example shows the value of the `health_check` field. See [Target health checks](reference.md#target-health-checks) for other modes and limits.

```json
{
  "kind": "https",
  "interval_seconds": 10,
  "timeout_seconds": 3,
  "failure_threshold": 3,
  "recovery_threshold": 2,
  "max_latency_ms": 800,
  "path": "/health",
  "expected_statuses": [200],
  "body_contains": "service=ready",
  "body_not_contains": "maintenance"
}
```

This example uses the default GET method. A 200 response must still meet the [body and latency requirements](operations.md#detect-application-failures-with-http-200). Remove both body conditions when switching to `"method": "HEAD"`.

| Update endpoint | Check field and other inputs | When the field is omitted |
| --- | --- | --- |
| `PUT /api/v1/native-route-backends/{path}` | `health_check` alongside `backends` | Preserve the existing check |
| `PUT /api/v1/public-routes/{id}` | `config.health_check` in the full configuration, plus `revision` | Remove the check |
| `PUT /api/v1/route-ingresses/{id}/paths/{path_id}` | `health_check` alongside path settings and `revision` | Preserve the existing check |

Explicit `null` removes the check on all three endpoints. Include all additional native backends you want to retain. An empty array removes them. Read-only responses hide the check path, headers, body conditions, certificate verification name, and UDP payloads.

Create an [alert rule](operations.md#configure-alerts) with `POST /api/v1/alert-rules`. For `event_type` set to `native_target_unhealthy`, use the native mapping’s `path` as `resource`. For `public_target_unhealthy`, use the business route ID or the route ID of the WebSocket conversion path. Omit `resource` to match all resources of that type in the current account. Set additional delays in `fire_after_secs` and `recover_after_secs`. Query `GET /api/v1/alerts` for alert instances and `GET /api/v1/notification-deliveries` for delivery records.

## Two-factor authentication {#two-factor-authentication}

Account two-factor authentication uses RFC 6238 TOTP. Codes use six ASCII digits and change every 30 seconds. Once enabled, the server verifies the password first, then checks an authenticator code or a single-use recovery code. It creates a session after verifying both factors.

| Request | Purpose |
| --- | --- |
| `GET /api/v1/two-factor` | Read the signed-in account's enrollment status. |
| `POST /api/v1/two-factor/setup` | Verify the current password and generate a pending secret. |
| `POST /api/v1/two-factor/enable` | Verify an authenticator code, complete enrollment, and return 10 single-use codes in `recovery_codes` in this response. |
| `DELETE /api/v1/two-factor` | Verify an authenticator code and remove the enrollment. |

`POST /api/v1/login` accepts a recovery code in `recovery_code`. When the optional `reset_two_factor` is true, the same sign-in consumes that code and removes the previous enrollment and its remaining recovery codes. Writes use an encrypted envelope issued for a single-use credential challenge. Sensitive operations require an authenticator code or current password according to the account's settings. Consult each endpoint in OpenAPI for its request fields. Verification covers password changes, user account changes, device access changes, device identity revocation, certificate downloads, and backup restore. Only accounts without two-factor authentication can briefly reuse password confirmation for certificate downloads in the same session.

## Responses and live data {#responses-and-events}

The standard management API error body has `code`, `trace_id`, `error`, and `field_errors`. Handle failures using the HTTP status and `code`. Keep the `trace_id` when diagnosing an error. Check the running build's contract and permission configuration for each endpoint's request fields, response statuses, and permissions.

Query runtime status with `GET /api/v1/status`. Subscribe to console snapshots with `GET /api/v1/events`, which responds with `text/event-stream`. Handle `reset` and `snapshot_limit` as described in the contract. The latter tells the client to use regular queries. [Permission implementation](../../crates/tunnel-management/src/role_permissions/) · [API contract source](../../crates/tunnel-management/src/openapi.rs)

## Client resource snapshots

These endpoints return the latest sample for each client visible to the current account. The `resources` field is null or absent when a client is offline, has not reported, or last reported more than 45 seconds ago. Unavailable individual measurements are null.

| Endpoint | Snapshot location |
| --- | --- |
| `GET /api/v1/clients` | `items[].resources` |
| `GET /api/v1/clients/options` | `[].resources` |
| `GET /api/v1/events` | `clients[].resources` in the SSE snapshot |

In this example `resources` object, CPU usage is relative to the container’s 0.5-core limit. Memory usage reflects the visible host. Memory and disk utilization are 50% and 25%, respectively.

```json
{
  "received_at_ms": 1797292800000,
  "deployment": "container",
  "cpu_scope": "cgroup",
  "memory_scope": "host",
  "cpu_percent": 87.0,
  "cpu_cores": 0.5,
  "memory_used_bytes": 4294967296,
  "memory_total_bytes": 8589934592,
  "disk_used_bytes": 10737418240,
  "disk_total_bytes": 42949672960
}
```

- `received_at_ms` is the server’s Unix timestamp in milliseconds at receipt. Values for `deployment` are `native`, `container`, or `unknown`. Each of `cpu_scope` and `memory_scope` is `host`, `cgroup`, or `unknown`.
- `cpu_percent` ranges from 0 to 100. Fractional `cpu_cores` values are valid, above 0 and up to 65536. Memory and disk usage each have paired used and total values in integer bytes or two nulls. The total must be positive and at least as large as the used value. Disk usage covers the filesystem containing the client’s working directory.
- For [client resource alerts](operations.md#configure-client-resource-alerts), use `client_cpu_usage`, `client_memory_usage`, or `client_disk_usage` as `event_type`. Use a client ID as `resource` or omit it for all clients in the account. Under `policy.metric`, set `trigger` and `recovery` as percentages, `window_secs` as the observation window in seconds, and `min_samples` as the minimum valid sample count.

## Client registration and deployment

- `GET /api/v1/clients/types` returns the client types available for registration. Use `native`, `frp` or `neutrino` as `client_type` when adding a client. Omitting the field requests a native client. The gateway rechecks the protocol switch when registering the instance.
- `GET /api/v1/clients/{id}/deployment/options` returns the available deployment options for the instance. Submit `POST /api/v1/clients/{id}/deployment` using a credential challenge. Set `artifact` to `preview`, `file` or `bundle`. A preview includes the configuration filename, its content and the list of files. To download one file, supply its full relative path from the list in `file`. Set `jks_password` when requesting the Neutrino JKS or a bundle that contains it.
- Use `POST /api/v1/clients/{id}/frp-certificate` to manage an FRP instance certificate. Inspecting its fingerprint and downloading an existing certificate require `clients.key`. Issuing, importing and revoking a certificate also require `clients.configure`, including automatic issuance during the first deployment download. On changes, pass the last observed `expected_fingerprint` to avoid overwriting a concurrent rotation. List the proxies currently registered by the instance with `GET /api/v1/clients/{id}/frp-proxies`.
- `GET /api/v1/clients/{id}/neutrino-mappings` returns the instance's mappings and current revision. Use that revision when submitting changes with `PUT`. On a revision conflict, read the current state before applying changes.

## Backup jobs

The backup API requires a signed-in system administrator. `GET /api/v1/system/backup` returns the policy, archive records, and latest restore status. `POST /api/v1/system/backup/settings` saves the full configuration or updates `schedule` or `storage` separately using `section`.

| Request | Behavior |
| --- | --- |
| `POST /api/v1/system/backup/records` | Submits a manual backup and returns `202 Accepted`. Query the backup state for the final result. |
| `GET /api/v1/system/backup/records/{id}/download` | Returns the completed `.tar.gz` containing a logical database dump and an integrity manifest. |
| `DELETE /api/v1/system/backup/records/{id}` | Deletes the object and its record, returning `200` and `{"ok":true}`. Returns `409` during an active job or `503` if object storage rejects the deletion. An object storage error leaves the record in place. |
| `POST /api/v1/system/backup/records/{id}/restore` | Verifies the authenticator code, or the current password if two-factor authentication is off, and returns `202 Accepted`. Query the job after the gateway comes back. |

[Console workflow](operations.md#backup-and-restore) · [Backup API contract](../../crates/tunnel-management/src/openapi/backup/mod.rs)

## Operations endpoints

| Request | Behavior |
| --- | --- |
| `GET /api/v1/active-links` | Lists the current account's active links. Filter by `kind`, `path`, or `keyword`. `sampled_at` uses Unix milliseconds. |
| `GET /api/v1/active-links/{id}` | Returns the endpoints, state, byte counts, and bandwidth settings for one link. |
| `PUT /api/v1/active-links/{id}/bandwidth` | Applies additional `ingress` or `egress` limits to one link. Set a direction to `null` to restore its existing policy. |
| `DELETE /api/v1/active-links/{id}` | Closes the specified link. Its mapping continues to accept new connections. |
| `POST /api/v1/notification-channels/{id}/test` | Queues a test using the saved channel settings and returns `202` with an `operation_id`. Use `GET /api/v1/notification-deliveries` with `channel_id` and `event_type=channel_test` to check delivery. |
| `GET /api/v1/login-security/ban-rules/test?ip=<IP>` | Returns the currently effective rules that match the supplied IP in `matches`. Requires a system administrator. |

Public route link changes require `public.manage`. Other link changes require `mappings.edit`. Limits and disconnects apply to the specified connection. [Active link API contract](../../crates/tunnel-management/src/openapi/mappings/activity.rs) · [Notification API contract](../../crates/tunnel-management/src/openapi/notifications.rs) · [Ban-rule API contract](../../crates/tunnel-management/src/openapi/login_security.rs)

### Connection activity logs

The activity-log API provides paginated history, single-record details, and security-group scoped queries. Filters include a source IP or CIDR such as `192.168.0.0/16`, a time range, tunnel business, mapping path, protocol, client or server-direct target, security action, and connection status. Responses include the source address and GeoX enrichment, start/establishment/disconnect times, duration, bytes in both directions, UDP datagram counts, matched security-group rules, and the close reason. Denied requests are included with an empty establishment time.

Activity logs follow the signed-in account's mapping and security-group permissions. System administrators can change the retention period in System Settings. The default is 30 days. Use `GET /api/v1/openapi.json` from the running server for exact paths, request fields, pagination, and permissions. See [Connection activity logs](activity-logs.md) for field and console details.

## Recover an expired device certificate

`POST /api/v1/clients/{id}/certificate/recover` issues a recovery ZIP for a device owned by the signed-in account that is still allowed to connect. Its active certificate must have expired. The request requires `clients.key` and `rotation.manage`. Submit a new credential challenge with the authenticator code or current password for each request. The successful response is `application/zip`. The certificate becomes active after mutual authentication by the original device. A missing device or one owned by another account returns `404`. A still-valid certificate, blocked access, or a changed certificate generation returns `409`. [Certificate recovery steps](operations.md#certificate-rotation) · [API contract](../../crates/tunnel-management/src/openapi/access.rs)

## MQTT relay activity

`GET /api/v1/mqtt-relays` returns a paginated list of relays visible to the signed-in account. `enabled` is the configuration state. For an enabled relay, `activity` contains `online_devices`, `waiting_devices`, `connecting_devices`, `retrying_devices`, `observed_at`, `last_connected_at`, and `last_failure`. Disabled relays return `activity: null`. Timestamps use Unix seconds, and a failure contains `stage` and `at`. Timestamps and the last failure can be null. [MQTT API contract](../../crates/tunnel-management/src/openapi/access.rs)
