# Operations and recovery

[Documentation](README.md) · [简体中文](../zh-cn/operations.md)

## Client resource monitoring and alerts

Open **Clients → List** and check the CPU, memory, and disk percentages under **Resource usage**. Select the client name, then **Runtime status → System resources** to see the report time, deployment type, CPU core count, and used and total memory and disk capacity. Native Linux, Windows, and macOS clients sample automatically without elevated privileges. Missing, offline, or expired readings appear as unknown. [Report protocol and freshness](reference.md#client-resource-reports)

- Linux containers read CPU and memory limits separately from cgroup v1 or v2. Each available limit determines the corresponding usage percentage. Unlimited or unreadable limits fall back to visible host values. Check each scope before comparing clients. A container limited to 0.5 CPU cores with no memory limit shows CPU usage relative to that half core and memory usage for the visible host.
- Disk usage covers the filesystem containing the client’s working directory. Monitor data volumes separately if they use a different filesystem.

### Configure client resource alerts

1. Regular users with alert configuration permissions can create rules under **Notifications → Notification Channels → Alert Rules**. Select **Client CPU usage**, **Client memory usage**, or **Client disk usage**. Choose one client or leave the scope blank to evaluate each client in the current account separately.
2. Under **Trigger and Recovery**, set the trigger threshold (1%–100%), recovery threshold (at least 0% and below the trigger), observation window (15–300 seconds), and minimum valid sample count. All four values are integers, defaulting to 85%, 75%, 60 seconds, and 0 samples respectively. Set the minimum to 0 to require at least one sample, or use 1 through the window length in seconds divided by 15 and rounded down. Choose delivery channels for notifications or leave them empty to record events only.
3. Each client’s arithmetic mean uses the most recent continuous series of valid samples for that metric and scope within the window. A missing measurement, a gap over 45 seconds, or a change of scope starts a new series. A mean at or above the trigger threshold meets the fault condition. A mean at or below the recovery threshold meets the recovery condition. The configured trigger and recovery durations still apply. Evaluation pauses when the client is offline, the latest reading is missing or stale, or there are too few samples. Missing values never count as zero. Reading the same report again does not add samples.

For example, set CPU trigger and recovery thresholds to 85% and 75%, with a 60-second window and a minimum of 3 samples. Readings of 82%, 88%, and 91% average 87%, meeting the trigger condition. A subsequent disconnect does not automatically clear the alert. The client must build a fresh sample window after reconnecting. [API fields and event names](management-api.md#client-resource-snapshots)

## Target health checks and alerts

The gateway checks each primary and additional target on the schedule configured for its mapping or route. Probes use the selected client or a direct connection from the gateway even when there is no application traffic. Routes sharing a public port have independent checks. These probes cover the path to the target. Verify public DNS, entry certificates, and external reachability from a visitor’s network separately.

### Schedule checks

Under **Mappings**, choose the service to check. Checks work with a single target as well as a pool.

| Service | Where to configure checks |
| --- | --- |
| Native TCP/UDP | Native Tunnels → Details → Health Checks and Load Balancing → Configure Health Checks and Load Balancing |
| Web Reverse Proxy, HTTPS passthrough, TCPMUX | Route Tunnels → Business Routes → New or Edit Route → Health Check |
| WebSocket to TCP/UDP | Route Tunnels → WebSocket to TCP/UDP → Details → URL Paths → New or Edit Path → Health Check |

Choose one of the [seven checks](reference.md#target-health-checks) for the **actual target protocol**. For example, choose HTTP for a UDP listener forwarding to HTTP. Choose UDP for WebSocket forwarding to UDP. If one path has both TCP and UDP targets, separate them by protocol before enabling checks.

1. New configurations start with checks off. The form suggests a 10-second interval, a 3-second timeout, and a threshold of 3 consecutive failures. Expand **Advanced conditions** (高级条件) to set the recovery threshold and latency limit.
2. Choose TCP to check whether connections succeed. For UDP, send a safe request that elicits a reply. A reply is required, so this check is unsuitable for receive-only services.
3. To check a web service, select HTTP or HTTPS and enter a read-only origin path such as `/health`. Leave the status list blank to accept 200–399. Both 502 and 503 count as failures. Enter `200, 204` to accept only those codes. A successful TCP connection alone cannot verify an HTTP status.
4. Save and enable the service. Check the last probe time, latency, consecutive failure and success counts, reason, and HTTP status for each target. Load balancing skips unhealthy targets for new traffic. Probes continue. The target becomes eligible again once it reaches the consecutive success threshold. The default recovery threshold is 1.

**Standalone WebSocket to TCP/UDP broadcast paths use checks only for monitoring and alerts.** The gateway continues to broadcast to all configured targets regardless of their health status.

### Detect application failures with HTTP 200

Suppose the origin’s `/health` always returns HTTP 200, includes `service=ready` only when the service and its dependencies are available, and adds `maintenance` during maintenance. Choose HTTPS and accept only `200`. Expand **Advanced conditions**, select GET, require `service=ready`, and exclude `maintenance`. A missing readiness marker or a maintenance response now counts as a failure. HEAD only checks the headers and status.

If a check must finish within 800 milliseconds, set a 3-second timeout and an 800-millisecond latency limit. A 900-millisecond probe, including connection setup, then fails even with a 200 status and the expected body. [Body check limits](reference.md#http-and-https-body-checks) · [Example configuration](management-api.md#target-health-checks-and-alert-rules)

### Configure alerts

1. Under **Notifications → Notification Channels**, create and enable a DingTalk, WeCom, Lark, webhook, or SMTP channel. Open **Alert Rules** and select **New Rule**.
2. Choose **Native mapping target unhealthy** (原生映射目标健康异常) for native ports or **Business route target unhealthy** (业务路由目标健康异常) for business routes and WebSocket conversion paths. Select one resource or leave the scope blank to cover all resources of that type in the current account. You can create rules before enabling probes.
3. Select the severity, enable the rule, and choose 1–8 delivery channels. Preview the message if needed. Under **Trigger and Recovery**, set each duration to 0–86400 seconds. Configure temporary muting, daily quiet hours, repeat suppression, and merging of short-lived alerts as needed.
4. Save the rule. Check **Alert Instances** for fault and resolution details and **Delivery Records** for each channel’s result. Muted events are still recorded.

The trigger timer starts when **any target reaches its consecutive failure threshold**. The recovery timer starts when all targets are healthy. Set either timer to 0 for no additional delay. The alert service reads probe results in batches every 5 seconds. Queueing and channel delivery add latency. Disabling or deleting the service or turning checks off also resolves existing alerts, with the reason included.

For example, check `/health` every 10 seconds with a failure threshold of 3, a recovery threshold of 2, a trigger duration of 0 seconds, and a recovery duration of 30 seconds. Responses of 502, 503, and 503 mark the target unhealthy on the third check. The rule fires when it observes the failure, even if other backends can still serve requests. The target remains unhealthy after the first success and can receive traffic after the second consecutive success. Another failure during recovery resets the success count. All targets must remain healthy for 30 seconds before a recovery notification is due. [Management API](management-api.md#target-health-checks-and-alert-rules)

## Notification templates

Open **Notifications → Notification Templates** to browse DingTalk, WeCom, Feishu, Webhook and SMTP email templates before adding a channel. Select an event and preview an alert, recovery or channel test. Previews use sample data and do not send messages.

Messages show the client, mapping, domain or channel name. For a configured channel, edit the title and body for each event and preview changes before saving. Email uses HTML, bots use platform-specific Markdown or cards, and webhooks use JSON. Restoring defaults clears only the selected override.

## Startup and acceptance checks

1. Start an existing server with its original startup configuration and database. The database holds its managed signing material, transport token, and other runtime state. The client keeps its local identity and its registration key or broker credentials. [Deployment directories](../../deploy/README.en.md#data-and-log-directories)
2. Open the console through the node's trusted HTTPS management endpoint. Check **System → System Settings → System Information** and read `GET /api/v1/openapi.json`. A successful management API request checks the management listener. Check the device control connection and traffic forwarding separately. [Management API](management-api.md)
3. Run `client --config ./client.yml status` on the client host to check the local process and confirmed control connection. Verify the client is online under **Clients → List**. Check the mapping's applied version and listener status, then send real application traffic through the route. [Client commands](reference.md#common-commands) · [Troubleshooting](faq.md)
4. On deployments with the dedicated metrics listener, use `GET /healthz` to confirm the listener is up, and `GET /readyz` for database readiness. Prometheus uses a dedicated Bearer token for `GET /metrics`. [Metrics configuration](reference.md#server-configuration)

Probe the HTTP response body or TCP echo from the network that uses the mapping. Use Prometheus to track the most recent successful backup, the recorded duration, and failures. [Scrape configuration, forwarding probes, and alerts](../../deploy/monitor/)

## Certificate rotation

Gateway and device certificates under the current cryptographic policy rotate every six hours by default. Open **Resources → Certificate Rotation** to review device certificates, gateway certificates, and keys. If the server can read the configured root certificate and private key, it can sign a successor Tunnel CA under the same root. For offline issuance, use `server issue-pki-successor` in the offline signing environment to issue a successor. Point `TUNNEL_PKI_SUCCESSOR_DIR` to that directory and activate the successor under **Gateway and Keys**. [Configuration and CLI reference](reference.md)

Switching from the previous cryptographic policy requires a fresh installation and new certificate issuance. [Fresh installation](setup.md)

A direct client configured with `root` can receive a new Tunnel CA issued by the same root over HTTP/3. A direct client deployed from a certificate ZIP can use `web_ca` to specify the public deployment root and receive the same updates. For clients that trust the Tunnel CA directly and for MQTT clients, distribute the new `tunnel-ca.pem` over a trusted channel and reload the updated configuration. For a deployment root change, distribute the administrator-verified trust material to clients first, establish overlapping trust, activate the new issuer, verify device connectivity, and retire the old trust. [Certificate setup](setup.md#generate-a-root-ca) · [Rotation implementation](../../crates/tunnel-management/src/gateway_rotation/)

Check identity status with `client --config client.yml status`. The `recovering_identity` phase means that the client is retrying trusted enrollment with backoff.

**Direct native clients with `root` configured.** If the device certificate expires or the old identity can no longer authenticate, the client enrolls again with its current registration key and public `root.pem`. A network timeout alone does not clear the identity. After an interruption the client can retry the same request. It verifies the new certificate before replacing its local identity. If the phase changes to `identity_expired`, check the registration key, root certificate, and device access status. Correct any problems and restart the client.

The server verifies the registration key, device and account permissions, and proof of key possession in the CSR. When it issues and saves a certificate for a new public key, the server retires the old identity, cancels pending rotation, invalidates the previous certificate bundle, and closes old sessions. The client confirms the new identity over the mutual TLS control connection. Its client ID, mappings, and security groups stay in place.

**Manual certificate recovery.** For a pre-issued certificate or MQTT client in `identity_expired`, an account with `clients.key` and `rotation.manage` verifies the original device and selects **Recover Expired Certificate** on its certificate panel. The device must have an expired active certificate and still be allowed to connect. Every recovery ZIP request requires a fresh authenticator code, or the current account password if two-factor authentication is off. [Recovery endpoint](management-api.md#recover-an-expired-device-certificate)

Deploy the ZIP to the original device using its existing access mode. Keep its identity directory and update `certificate`, `certificate_key`, and `tunnel_ca`. Direct clients retain the same `client_key`. Remove `root` when switching a root-enrolled client to the recovery bundle. Run `client --config client.yml reload` to activate the replacement after the gateway confirms the control connection.

## Backup and restore

The [upgrade from official v0.0.1-v0.0.9](setup.md#upgrade-from-official-v001-v009) runs automatically during normal gateway startup. Backup and restore operations do not trigger upgrades or allow downgrades. Verify the database engine and schema before restoring. Never reconnect older programs to upgraded databases or identity volumes.

A system administrator opens **System → System Settings → Backup** on a single gateway. This feature requires exclusive use of the database. Ordinary backups take a consistent snapshot, compress it, and write it to storage while the gateway continues serving traffic. An in-place restore closes gateway listeners and temporarily interrupts console, device, and application connections. Restore time depends on data size and storage performance. [Maintenance locks and backup jobs](../../apps/server/src/backup/job.rs)

1. In the object storage settings, enter the S3-compatible endpoint, region, bucket, and credentials. Set a prefix if needed, then test the connection. Standard Alibaba Cloud OSS regional endpoints use bucket hostnames automatically. For self-hosted services such as MinIO, select the addressing mode configured on the server. Manual and scheduled backups become available once object storage is configured. Downloads and restores check the archive size and SHA-256. Ensure the credentials associated with retained backup records can still access their objects. [Storage implementation](../../apps/server/src/backup/service.rs) · [Archive checks](../../apps/server/src/backup/archive.rs)
2. Set the scheduled time and retention, then select a time zone in the searchable dropdown. The default schedule runs daily at midnight in `Asia/Shanghai` with seven days of retention. If a running gateway is busy at the scheduled time, it runs the backup when idle later that day. Startup and schedule changes take effect from the next eligible time. Select **Manual Backup** to queue a job and download the `.tar.gz` after completion. [Scheduling implementation](../../apps/server/src/backup/schedule.rs)
3. Select a completed record and review the overwrite scope. Confirm with the administrator's two-factor code, or with the current password if two-factor authentication is off. Restore requires an archive from the same database engine and with the current schema. Backup settings and application data return to the backup point. Application records created afterward are removed, and current archive records are retained. When the gateway comes back, sign in with the restored administrator credentials and check the restore result, client connections, and application mappings. [Restore implementation](../../apps/server/src/backup/job.rs)

Each `.tar.gz` contains `database.sql`, a complete logical dump of the dedicated SQLite, MySQL, or PostgreSQL database, and an integrity manifest. Managed certificates, keys, and runtime settings are part of the database dump. The database stores the backup index and object storage holds the archives. Files in `logs/` are disposable operational logs. Restrict archive access. Back up startup configuration, external inputs, and `root.pem` separately. Keep an encrypted copy of `root.key` offline. [Database tools and storage notes](reference.md#backup-and-restore)

Restoring an archive also returns accounts, two-factor authentication settings, devices, and grants to the backup point. Recovery codes used or revoked after the backup may become valid again. Review and reapply later suspensions and revocations before reopening network endpoints. For a security incident, use controlled recovery in an isolated environment. [Controlled recovery](#controlled-recovery)

### Delete a backup

Select **Delete** on a backup record and confirm. The gateway uses the storage settings associated with that record to delete the object from its original bucket, then removes the database record. It also removes the record if the object is already absent. If object storage rejects the deletion, the record remains available for retry after you check the original bucket credentials and object retention policy. Let any active backup or restore finish before deleting an archive. After each successful backup, the gateway also cleans up archives past the retention period. [Backup API](management-api.md#backup-jobs)

### Object storage endpoints and addressing

Use the provider's S3 API base URL, required signing region, and bucket credentials. Remote endpoints use HTTPS. For a private CA, add its certificate to the trust store used by the gateway. Path-style addressing puts the bucket in the URL path. Virtual-hosted addressing puts it in the hostname.

| Storage | Endpoint and region | Addressing |
| --- | --- | --- |
| Alibaba Cloud OSS | For example, `https://oss-cn-chengdu.aliyuncs.com` and `oss-cn-chengdu` | Standard regional endpoints automatically use bucket hostnames |
| AWS S3 general-purpose buckets | `https://s3.<region>.amazonaws.com` and the bucket region | Choose based on the bucket and certificate. [AWS addressing](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html) |
| Cloudflare R2 | The account S3 API endpoint `https://<account-id>.r2.cloudflarestorage.com` and region `auto` | Path style. [R2 S3 API](https://developers.cloudflare.com/r2/api/s3/api/) |
| Backblaze B2 | The S3 endpoint and region shown in the B2 console | Path style or bucket hostname. Use an S3-compatible Application Key. [B2 S3 API](https://www.backblaze.com/docs/cloud-storage-call-the-s3-compatible-api) |
| Tencent Cloud COS | Use the interface that supports S3 signing, the actual regional endpoint and region, and the full bucket name `<name>-<APPID>` | Bucket hostname. Verify multipart upload and deletion with the credentials for your instance. [COS compatibility settings](https://rclone.org/s3/#tencent-cos) |
| MinIO, Ceph RGW, Garage | Your S3 API hostname and configured signing region | Path style works without per-bucket DNS. Bucket hostnames require matching DNS and TLS certificates. [MinIO](https://docs.min.io/aistor/developers/s3-api-compatibility/) · [Ceph](https://docs.ceph.com/en/latest/radosgw/s3/commons/) · [Garage](https://garagehq.deuxfleurs.fr/documentation/reference-manual/s3-compatibility/) |

The connection test writes and reads back a temporary object under the configured prefix, then removes it with an S3 single-object delete request. Manual deletion, retention cleanup, and cleanup after failed uploads use the same request. Archives over 8 MiB use multipart uploads, so backup credentials also need permission to upload parts, complete the upload, and abort it. For versioned buckets, use the bucket lifecycle settings to expire older object versions. [S3 storage implementation](../../apps/server/src/backup/s3.rs)

### Restore from S3 on a new host

1. Isolate the old gateway and the new host's application endpoints. Prepare an empty dedicated database of the same engine, an existing writable working directory, and S3 credentials scoped to reading the archive or its prefix. For SQLite, place the working directory outside the data directory. Select an immutable object version with `--version-id` when available.
2. Create a local JSON configuration with `endpoint`, `region`, `bucket`, `access_key_id`, and `secret_access_key`. The `prefix` and `path_style` fields are optional. Restrict access to the configuration file to the recovery operator. The SQLite example uses the following command.

   ```bash
   server restore-from-s3 --database sqlite --data-path ./data \
     --s3-config ./s3-readonly.json --object-key 'backup/archive.tar.gz' \
     --work-dir ./restore-work
   ```

3. For MySQL or PostgreSQL, set `--database mysql` or `--database postgres` and point `TUNNEL_DATABASE_URL` at the isolated empty database. Supply `--sha256` and `--size` if you have an independently recorded digest and length. The command checks the download length, manifest, SQL digest, and database schema. After import, it initializes an empty backup catalog and object storage configuration. The source archive remains in S3.
4. Record the returned `recovery_id`. The `sealed` phase prevents gateway startup. Use the same database connection parameters for controlled recovery, including `--data-path ./data` in the SQLite example. Complete `enter --confirm-isolation`, managed material verification, credential reset, device review, and `finish` before configuring the new gateway's backup destination and credentials. [Controlled recovery](#controlled-recovery)

## Controlled recovery

Controlled recovery verifies a recovery point, invalidates old credentials, and issues new device registration keys to verified devices in an isolated environment. Stop the old gateway, isolate its network endpoints, and stop application writes to the same database. Restore the database using the original engine. Managed online PKI, keys, and runtime settings come from that database. Deployments with explicitly configured external inputs also need the corresponding external files from the recovery point. [Database maintenance commands](../../apps/server/src/database_maintenance.rs)

1. Check the isolated copy with `server inspect-database --database sqlite --data-path ./restore`. For the SQLite example, prefix each subcommand below with `server secure-recovery --database sqlite --data-path ./restore`. For an external database, choose the corresponding `--database` value and point `TUNNEL_DATABASE_URL` at the isolated instance.
2. Run `status` to check the recovery state. After isolating the old gateway and its endpoints, run `enter --confirm-isolation` and record the returned `recovery_id`. For managed deployments, use `verify --recovery-id <ID>` to verify the database and its bound materials.
3. Run `devices --recovery-id <ID>` to list devices for review. Run `reset --recovery-id <ID> --admin-password-file <FILE>` to invalidate old credentials and access grants, clear two-factor enrollments, and suspend mappings and notification channels. For each reverified device whose owning account is authorized, run `issue-device-key --recovery-id <ID> --device <DEVICE_ID> --output <NEW_FILE>` and deliver the registration key through a trusted channel.
4. Wait at least 30 seconds from the isolation time recorded by `enter`, then run `finish --recovery-id <ID> --confirm-isolation`. Start the gateway on the isolated network, restore access for verified members and devices, and enroll the devices again. Verify mappings and notifications before reopening the endpoints. [Recovery implementation](../../crates/tunnel-storage/src/database/maintenance/recovery.rs) · [Recovery CLI](../../apps/server/src/database_maintenance/recovery.rs)

Controlled recovery disables both the FRP and Neutrino endpoints during `reset` and clears the legacy FRP shared token, OIDC policy, and Neutrino license keys. It retains endpoint TLS settings and Neutrino mappings for review. Issue new keys for verified clients, review their mappings and certificates, and enable the required compatibility endpoints before restoring service.

Retain each client's data directory, registration key, trust material, and connection configuration. When controlled recovery issues a new registration key, enroll the device again with its verified client configuration. [Client setup](setup.md#add-and-start-a-client)
