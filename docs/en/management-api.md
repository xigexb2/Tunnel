# Management API

[Documentation](README.md) · [简体中文](../zh-cn/management-api.md) · [Enrollment guide](setup.md)

## Get the API contract {#openapi-contract}

The server's management listener serves the running build's OpenAPI 3.1 contract at `GET /api/v1/openapi.json`. Use the frontend Nginx HTTPS address in browsers and scripts. Within a trusted network, you can also use HTTP on gateway port `9650/TCP`. This endpoint can be read directly.

With the matching server binary, export the same contract offline. The following command works in a POSIX shell or PowerShell 7.

```sh
./server export-openapi > openapi.json
```

On Windows, use `./server.exe`. The contract's `servers[0].url` is `/api/v1`, so a path such as `/clients` resolves to `GET /api/v1/clients` and other methods listed for that path. Initial device enrollment uses a separate HTTP/3 endpoint on `9650/UDP`. See the enrollment guide for its setup.

## Sessions, projects, and service accounts {#authentication}

| Use case | Request |
| --- | --- |
| Browser management | After login, the browser sends the `xigexb_session` cookie. Write operations with a request guard also require `X-Xigexb-Request: 1`. |
| Browser access to project resources | Use the session and send `X-Xigexb-Project: <project UUID>` to select a project the account can access. |
| Project automation | Send `Authorization: Bearer <service account token>`. The token already selects its project. If you also send the project header, the two must match. The account's permissions govern its routes and writes. |
| System and project membership administration | Use a signed-in session with the relevant permissions. GeoX, system download proxies, and backups belong to system administration in the personal workspace. |
| Sensitive operations | Supply the confirmation in the operation's request format. Credential operations with password confirmation still enforce account and project permissions. |

The following request lists clients for a project service account with client read permission. Set `TUNNEL_SERVICE_TOKEN` securely, replace the example domain, and run the command in a POSIX shell.

```sh
curl --fail-with-body 'https://console.example.com/api/v1/clients' \
  -H "Authorization: Bearer ${TUNNEL_SERVICE_TOKEN}"
```

## Responses and live data {#responses-and-events}

The standard management API error body has `code`, `trace_id`, `error`, and `field_errors`. Handle failures using the HTTP status and `code`. Keep the `trace_id` when diagnosing an error. Check the running build's contract and permission configuration for each endpoint's request fields, response statuses, and permissions.

Query runtime status with `GET /api/v1/status`. Subscribe to console snapshots with `GET /api/v1/events`, which responds with `text/event-stream`. Handle `reset` and `snapshot_limit` as described in the contract. The latter tells the client to use regular queries. [Permission implementation](../../crates/tunnel-management/src/role_permissions/) · [API contract source](../../crates/tunnel-management/src/openapi.rs)

## Backup jobs

The backup API requires a signed-in system administrator in the personal workspace. `GET /api/v1/system/backup` returns the policy, archive records, and the latest restore status. `POST /api/v1/system/backup/settings` can save the full configuration or update `schedule` or `storage` separately using `section`. Create and restore requests return `202 Accepted`. Query the backup API to confirm the final job state. Restore also verifies the current administrator password. If a maintenance job interrupts the connection, query again once the gateway returns. [Console workflow](operations.md#backup-and-restore) · [Backup API contract](../../crates/tunnel-management/src/openapi/backup/mod.rs)
