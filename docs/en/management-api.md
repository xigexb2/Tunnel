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

## Business routes

Use `GET /api/v1/public-routes/ports` for the account's available shared ports and `GET /api/v1/public-routes` for routes and listener status. Send `config` to `POST /api/v1/public-routes` to create a route. Send `config` and the current `revision` to `PUT /api/v1/public-routes/{id}` to update it.

[Web Reverse Proxy](reference.md#web-reverse-proxy) uses `config.kind: "http"`. Set the upstream protocols in `target` and `backends[].target`. Select [Server direct](reference.md#server-direct) with `config.provider: "server"`. Regular users with resource configuration permissions can manage authorized routes. Administrators register domains and upload certificates. The browser [converts Nginx and Pingora YAML files](examples.md#import-and-export-web-routes) locally and submits structured configuration when saving.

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

## Recover an expired device certificate

`POST /api/v1/clients/{id}/certificate/recover` issues a recovery ZIP for a device owned by the signed-in account that is still allowed to connect. Its active certificate must have expired. The request requires `clients.key` and `rotation.manage`. Submit a new credential challenge with the authenticator code or current password for each request. The successful response is `application/zip`. The certificate becomes active after mutual authentication by the original device. A missing device or one owned by another account returns `404`. A still-valid certificate, blocked access, or a changed certificate generation returns `409`. [Certificate recovery steps](operations.md#certificate-rotation) · [API contract](../../crates/tunnel-management/src/openapi/access.rs)

## MQTT relay activity

`GET /api/v1/mqtt-relays` returns a paginated list of relays visible to the signed-in account. `enabled` is the configuration state. For an enabled relay, `activity` contains `online_devices`, `waiting_devices`, `connecting_devices`, `retrying_devices`, `observed_at`, `last_connected_at`, and `last_failure`. Disabled relays return `activity: null`. Timestamps use Unix seconds, and a failure contains `stage` and `at`. Timestamps and the last failure can be null. [MQTT API contract](../../crates/tunnel-management/src/openapi/access.rs)
