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
| System administration | Use a signed-in session with the relevant permissions. System administrators manage GeoX, system download proxies, and backups. |
| Sensitive operations | Supply the confirmation in the operation's request format. Password confirmation also enforces account permissions and resource ownership. |

An account with client read permission can use a saved session to list the clients it can access. The following command reads an existing cookie file. Restrict access to that file to the account running the command.

```sh
curl --fail-with-body --cookie ./session.cookies 'https://console.example.com/api/v1/clients'
```

## Responses and live data {#responses-and-events}

The standard management API error body has `code`, `trace_id`, `error`, and `field_errors`. Handle failures using the HTTP status and `code`. Keep the `trace_id` when diagnosing an error. Check the running build's contract and permission configuration for each endpoint's request fields, response statuses, and permissions.

Query runtime status with `GET /api/v1/status`. Subscribe to console snapshots with `GET /api/v1/events`, which responds with `text/event-stream`. Handle `reset` and `snapshot_limit` as described in the contract. The latter tells the client to use regular queries. [Permission implementation](../../crates/tunnel-management/src/role_permissions/) · [API contract source](../../crates/tunnel-management/src/openapi.rs)

## Backup jobs

The backup API requires a signed-in system administrator. `GET /api/v1/system/backup` returns the policy, archive records, and the latest restore status. `POST /api/v1/system/backup/settings` can save the full configuration or update `schedule` or `storage` separately using `section`. Create and restore requests return `202 Accepted`. Query the backup API to confirm the final job state. Restore also verifies the current administrator password. If a maintenance job interrupts the connection, query again once the gateway returns. [Console workflow](operations.md#backup-and-restore) · [Backup API contract](../../crates/tunnel-management/src/openapi/backup/mod.rs)
