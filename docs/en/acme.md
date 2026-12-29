# ACME issuers and advanced options

[Documentation](README.md) · [简体中文](../zh-cn/acme.md) · [Issue and download business certificates](examples.md#deploy-business-certificates)

These settings apply to public HTTPS, WSS, and HTTP/3 business certificates. The current pure-Rust issuer uses Let’s Encrypt with a generated ECDSA P-384 key. Control connections and traffic forwarding between the managed server and native clients still require PQC.

The server now uses a pure-Rust ACME core in the same process for HTTP-01 and DNS-01. DNS-01 is wired for Cloudflare, AliDNS, DNSPod, DigitalOcean, Linode, Vultr, Route 53, Huawei Cloud, Baidu Cloud, DNS.LA, Gname, GoDaddy, Porkbun, Vercel, Netlify, and Gandi.

## SSL certificates and ordered domain names

Under **Resources → SSL Certificates**, select **New SSL certificate**, enter a display name and choose the account. Select **Manual upload** or **Automatic issuance (ACME)**. The type is fixed at creation. For manual certificates, see [Upload and download](examples.md#upload-and-download).

Saving a new ACME certificate opens **Issuance Settings**. You can reopen it from the certificate list. The drawer has three tabs.

- **Issuance settings** lets you configure automatic issuance, renewal lead time, validation method, and ACME contact email.
- On **Issuance domains**, enter 1 to 100 unique DNS names in order. The first is the primary name. All names go on a single certificate as subject alternative names. Different registered domains may share an order if you can validate them all. Wildcards require DNS-01. Names must be unique after lowercasing and removing a trailing dot.
- **Coverage query** checks [names on the current certificate](#verify-certificate-domains) without changing the request.

For DNS-01, search **DNS credentials** by name or provider. Selecting a credential sets the provider automatically. If no suitable credential is available, open **Resources → DNS credentials** and add one for the certificate owner with access to all validation records. Return to issuance settings, select **Refresh list**, and choose the credential. HTTP-01 needs no DNS credential.

Dynamic DNS, SSL certificate issuance, and domain renewal share [DNS credentials](management-api.md#dynamic-dns-and-dns-credentials). To rotate a key, edit the credential once. The next issuance reads the new value. Existing configurations with separately encrypted secrets can still run. Select a shared credential the next time you edit and save a DNS-01 configuration.

Enable issuance and set the renewal lead time (2–60 days, default 10). On first setup, select **Save** to store the settings. Check the domains and validation method, then select **Issue now**. A successful order starts automatic renewal. When a renewal is already scheduled, changing only the lead time recalculates the schedule without placing a new order. Run issuance again after changing the domains, contact email, validation method, or credential selection. Disabling issuance cancels future scheduling.

Issuance leaves domain registrations and associations unchanged. In **Domain Management**, you can add a domain without a certificate. If you select or replace a certificate, the server checks whether the current, valid certificate belongs to the same account and covers the domain. The certificate label and pending issuance list do not establish coverage. For example, `*.example.com` covers `www.example.com` but excludes `example.com` and `a.b.example.com`. A wildcard domain requires the exact wildcard entry on the certificate. If issuance is pending, leave the selection empty and edit the domain after issuance succeeds.

The server checks every associated host before deploying the new certificate. Review existing per-domain renewal policies to avoid duplicate orders.

## Delete an SSL certificate

Under Resources → SSL Certificates, choose Delete or Batch delete. The dialog lists the domains using each certificate. For live HTTPS traffic, choose Replace certificate and select a valid certificate from the same account that covers the domain. Unbinding requires confirmation and may interrupt HTTPS by retiring the deployed copy. Both changes take effect immediately and persist if you close the dialog.

After checking that all bindings are gone, confirm deletion. This removes the certificate material and its issuance schedule. Domains, routes and independent domain renewal policies remain in place. Queued or running orders and historical references block deletion. Refresh and review the selection if another administrator changes a certificate or binding.

## Certificate status and renewal time

Queued means the server accepted the request. Issuing means a worker claimed the job. Success requires validation and publication of the new certificate. Repeating a request for the same queued or running revision returns the existing job. The editor shows the last attempt, next automatic retry and time when another manual attempt is allowed. The five-minute cooldown starts when the worker claims the job. Saving unchanged settings preserves the outcome and retry plan. Changing order details requires another manual run. The current certificate remains available until replacement or expiration.

Under **Resources → SSL Certificates**, the expiration and renewal times use Beijing time (UTC+8). The first shows when the current certificate expires. The second shows the next automatic renewal scheduled after successful issuance. A dash (`—`) indicates no scheduled renewal, disabled issuance, a queued or running job, or a failed attempt. Open **Issuance Settings** to inspect errors and the next retry time.

| List status | Meaning |
| --- | --- |
| Awaiting upload / Unconfigured / Configured, awaiting issuance | No certificate material is available yet. Upload the manual certificate or configure ACME. Once the domain list is saved, select **Issue now**. |
| Queued / Issuing / Issuance failed | Job progress and failures take priority in the list. After a failed renewal, the previous certificate may still be valid. Check its expiration time. |
| Valid / Expiring / Expired | The certificate has more than 14 days left, has up to 14 days left, or has expired. The renewal lead time is a separate setting. |

## Verify certificate domains

Removing a domain covered directly or by a wildcard requires confirmation. Removal only changes the next order. Before saving, the console rechecks the entire list. You can save uncovered names and issue a new certificate to include them.

Use **Coverage query** in the certificate list or the **Coverage query** tab in **Issuance Settings** for an ACME certificate. Enter a name and select **Query**. This leaves the issuance list unchanged. The **Issuance domains** tab automatically checks the entire list. Select **Verify certificate domains** to repeat the check. Each request accepts 1–100 domains. Both actions check the current certificate’s subject alternative names (SANs) without querying DNS, saving settings, or placing an order.

For example, a certificate with only `*.example.com` in its SAN produces these results.

| Query | Result | Reason |
| --- | --- | --- |
| `*.example.com` | Explicitly listed | The SAN explicitly lists the same wildcard. |
| `app.example.com` | Covered by wildcard | The wildcard covers one subdomain level. |
| `example.com`, `a.b.example.com` | Not covered | The wildcard excludes the apex and deeper subdomains. |

After confirming name coverage, check certificate validity and client trust separately.

## Issuers

Administrators select the default issuer under **Resources → SSL Certificates → Global Issuance Settings**. To manage an existing domain policy, open **SSL Certificates → Domain renewal and history**, select the domain, and open **Automatic Issuance and Renewal**. Select **Edit Renewal Configuration**. For a new order, create an SSL certificate with automatic issuance. Under **Issuer**, choose **Inherit global settings** or **Configure separately**. An inherited policy uses the global issuer and external account binding (EAB) in effect when the request runs. An override uses the domain’s own issuer and EAB.

| `issuer` | Default ACME v2 directory | EAB |
| --- | --- | --- |
| `letsencrypt` | `https://acme-v02.api.letsencrypt.org/directory` | Unsupported |
| `letsencrypt_staging` | `https://acme-staging-v02.api.letsencrypt.org/directory` | Unsupported |
| `actalis` | `https://acme-api.actalis.com/acme/directory` | Required |
| `digicert` | `https://acme.digicert.com/v2/acme/directory` | Required |
| `globalsign` | `https://emea.acme.atlas.globalsign.com/directory` | Required |
| `google` | `https://dv.acme-v02.api.pki.goog/directory` | Required |
| `sectigo` | `https://acme.sectigo.com/v2/DV` | Required |
| `sslcom` | `https://acme.ssl.com/sslcom-dv-rsa` | Required |
| `zerossl` | `https://acme.zerossl.com/v2/DV90` | Optional, see email disclosure below |
| `litessl` | `https://acme.litessl.com/acme/v2/directory` | Required |
| `custom` | Required HTTPS directory | Depends on issuer |

- Leave `directory_url` empty for the listed default. DigiCert, GlobalSign, Sectigo, and SSL.com allow account or tenant directories under their respective domains over HTTPS port 443. Other presets use fixed directories. For `custom`, specify a trusted HTTPS directory URL. Custom directories may use another port. URLs are limited to 2048 bytes and cannot include credentials, a query string, or a fragment. Custom directories cannot point to `acme.zerossl.com`. Choose the ZeroSSL preset to use that service.
- Set `order_timeout_seconds` to 30–420 seconds (default 420). Normal browsers do not trust staging certificates. Isolate test deployments. Instances started with `--acme-staging` do not place production orders.
- `proxy_id` is optional and references an HTTP, HTTPS, SOCKS5, or SOCKS5H proxy registered under **System → Proxy Configuration**. Leave it empty for a direct connection. The proxy applies only to server requests to the ACME authority. HTTP-01 validation requests still reach the public challenge endpoint directly. A failed selected proxy is not silently replaced by an unrelated proxy.
- A manual EAB consists of an issuer-provided `kid` (1–256 characters) and `hmac` (1–1024 Base64URL characters). Changing the issuer or directory clears the old EAB. **When ZeroSSL is selected without a manual EAB, initial registration sends the ACME contact email to ZeroSSL to obtain one.** Check permissions, quotas, and terms before using a paid or tenant-specific directory.

## Multi-domain certificates

Use `options.additional_domains` on the primary domain’s policy to include up to 99 distinct additional names, for a maximum of 100 names per certificate. All domains must already be registered to the same account. A wildcard anywhere in the group requires DNS-01 for the entire group. DNS credentials must cover all validation records. With HTTP-01, each name must be reachable on public port 80.

For example, with `example.com` as the primary domain, use `"additional_domains": ["www.example.com", "*.apps.example.com"]` to request a single certificate. Successful issuance publishes the same certificate and key to all group members together. Manage the group on the primary domain and avoid overlapping policies.

## Key sources and algorithms

| `key_source` | Behavior |
| --- | --- |
| `random` | Default. Generate a new private key on each issuance. |
| `reuse` | Reuse the current domain certificate’s key. Requires an existing current certificate. |
| `custom` | Supply an unencrypted PEM private key of up to 16 KiB. |

| `key_algorithm` | Site key |
| --- | --- |
| `EC384` | ECDSA P-384, default. The built-in issuer currently uses this algorithm |
| `EC256` | ECDSA P-256. Supported by the built-in issuer |
| `RSA2048` | 2048-bit RSA |
| `RSA3072` | 3072-bit RSA |
| `RSA4096` | 4096-bit RSA |
| `RSA8192` | 8192-bit RSA |

The six key types apply to automatic issuance and manual uploads. For reused or custom keys, the chosen algorithm and curve or bit length must match the actual key. Accepted unencrypted formats are PKCS#8, EC SEC1, and RSA PKCS#1. Issuers and account products can restrict algorithms and key lengths, especially large RSA keys. Verify support with the selected issuer.

## Advanced options

| Console field | Field in `options` and behavior |
| --- | --- |
| Certificate validity | `validity_hours`, 1–8760 hours. Omit to use the issuer’s default. Check the issued certificate for the actual validity period. |
| Preferred chain | `preferred_chain`, up to 128 printable ASCII characters with internal spaces allowed. Applies only when the issuer offers the requested alternate chain. |
| ACME profile | `profile`, an issuer-supported name of 1–64 letters, digits, underscores, dots, or hyphens. |
| Omit common name | `omit_common_name` defaults to `true`. The request omits the CN and still includes the domain in the SAN. |
| Disable renewal suggestions | `disable_ari` defaults to `true`. Set it to `false` to request [RFC 9773 renewal information](https://www.rfc-editor.org/rfc/rfc9773.html). A suggestion can move the local renewal date earlier. If it is unavailable, the local schedule still applies. |

Issuers may ignore or reject unsupported validity or profile requests. Leave them unset until you confirm support. The [renewal lead time and expiry warning](examples.md#issue-and-renew) are configured separately.

### DNS-01 only

Omit these settings with HTTP-01. See [deployment instructions](../../deploy/README.en.md#automatic-business-certificates) for public validation. Wildcards require DNS-01. [16 DNS providers and credentials](reference.md#acme-validation-and-credentials)

| Console field | Field in `options` and behavior |
| --- | --- |
| DNS resolvers | `dns_resolvers`, up to 10 resolvers. Use a unicast IPv4 address or `udp://`, `tcp://`, `tls://`, `dot://`, `https://`, `doh://`, `quic://`, or `doq://` URL. When a system proxy is selected without a DoH resolver, AliDNS DoH (the service corresponding to 223.5.5.5) and Cloudflare DoH are used as fallbacks. |
| Wait time | `dns_wait_seconds`, 1–300 seconds. A fixed wait skips all TXT propagation checks. Waiting too little can cause validation failure. |
| Timeout | `dns_timeout_seconds`, 1–300 seconds for authoritative DNS queries only. |
| TTL | `dns_ttl_seconds`, 1–86400 seconds for challenge TXT records. Cloudflare requires at least 120 seconds, GoDaddy v3 requires 600, and Porkbun, Linode, and Gandi require 300. Other provider and plan limits can apply. |
| Disable CNAME | `disable_cname` defaults to `false`. Enabling it stops following challenge CNAME records. Keep the default for delegated validation. |

## Automatic retries

An ACME order containing multiple SANs is evaluated as one unit. The protocol does not allow one failed authorization to be reset inside the same order. The server creates a new order with the same names, and the authority can normally reuse authorizations that are already `valid`, so only failed or not-yet-effective names need a new challenge. Failed jobs use a five-minute base delay with exponential backoff and jitter, capped at six hours, to avoid rate limits. An authority-provided retry time takes precedence over the local interval. `max_retries` limits attempts for the whole order, while the lease and worker slots bound concurrent issuance.

Set `options.max_retries` per issuance policy from 0 to 10 (default 5). The initial attempt does not count toward the retry limit. Setting 0 stops automatic retries after a failure. The default allows up to 6 attempts per round.

After each failure, the base delay doubles from 5 minutes up to 6 hours, with an additional 0–59 seconds per retry. The 5 default retries use base intervals of 5, 10, 20, 40, and 80 minutes from the preceding failure.

After the last allowed failure, the policy status becomes `exhausted` and `next_attempt_at` is `null`. Check the issuance log and resolve the cause before starting a new round manually. Manual runs still observe the 5-minute cooldown. Check the log for individual results and the domain policy for the retry limit.

## Issuance logs and TXT cleanup

Under **Resources → SSL Certificates → Domain renewal and history**, choose a domain and open **Issuance Logs**. Filter by result, show only TXT cleanup problems, or expand a record. Refresh manually or wait for the 5-second refresh while a job runs. The last 50 attempts per primary domain appear newest first. Other active members of the same account’s certificate group can view the primary domain’s logs. Deleting the primary domain removes its logs.

Check issuance and TXT cleanup separately. An issued certificate (`issued`) remains usable even if cleanup shows a warning. Other results include `running`, `failed`, `superseded` by another task or configuration, and `interrupted`. An unfinished attempt older than 10 minutes appears interrupted. Review the stage, reason, actual issuer, and next attempt time before retrying.

| `cleanup` | Action |
| --- | --- |
| `not_needed` | HTTP-01 or no DNS challenge record was created. No cleanup needed. |
| `pending` | Cleanup is in progress. Refresh later. |
| `completed` | The built-in ACME cleanup process finished normally. DNS caches may still contain old values. |
| `failed`, `unconfirmed` | Cleanup failed or its outcome is unknown. Check the DNS provider. |

For DNS-01, the built-in ACME flow attempts TXT cleanup both after normal completion and after failed validation. Forced termination can leave records behind. Compare the issuance time and domain against the DNS provider’s change history, including any CNAME delegation for `_acme-challenge`. Once the relevant orders have stopped, remove only TXT values confirmed to belong to this attempt. Other orders may share the same name. Keep unrelated values intact and ask the DNS administrator to verify ownership if uncertain.

## Management API example

Administrators read the global `authority`, `revision`, and `eab_configured` with `GET /api/v1/acme-settings`. Send the current `revision` and `authority` in a PUT to the same endpoint. For the same issuer and directory, omit the top-level `eab` to retain it or send `null` to remove it. Issuers requiring EAB must have a valid binding.

Add the following fields to the [domain renewal request](management-api.md#business-certificates-and-renewal) to select Let’s Encrypt staging and ECDSA P-384 for one domain. This leaves other domains unchanged. Set `options.authority` to `null` to inherit the global settings.

```json
{
  "options": {
    "authority": {
      "issuer": "letsencrypt_staging",
      "order_timeout_seconds": 420,
      "proxy_id": null
    },
    "key_source": "random",
    "max_retries": 5,
    "key_algorithm": "EC384",
    "omit_common_name": true,
    "disable_ari": true
  }
}
```

Omitting `options` during initial setup uses the defaults. Omitting the entire `options` object on an update retains the existing settings. A domain’s top-level `eab` applies only to an issuer override. The top-level `custom_private_key_pem` applies only to a custom private key. Management responses use `eab_configured` and `custom_key_configured` to indicate stored material and omit secret values.
