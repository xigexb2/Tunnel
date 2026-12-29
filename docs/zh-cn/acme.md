# ACME 签发机构和高级选项

[文档首页](README.md) · [English](../en/acme.md) · [申请和下载业务证书](examples.md#部署业务证书)

这些设置用于公网 HTTPS、WSS 和 HTTP/3 业务证书。当前纯 Rust 签发器使用 Let’s Encrypt 和随机 ECDSA P-384 密钥。受控服务端和原生客户端之间的控制、业务转发仍强制使用 PQC。

当前服务端已使用纯 Rust ACME 核心并在同一进程内执行 HTTP-01 和 DNS-01。DNS-01 支持已接入 Cloudflare、阿里云 DNS、DNSPod、DigitalOcean、Linode、Vultr、Route 53、华为云、百度智能云、DNS.LA、Gname、GoDaddy、Porkbun、Vercel、Netlify 和 Gandi。

## 独立证书与签发域名

在「资源 → SSL证书」新建证书。名称是给管理员看的标签，例如「办公系统」。打开「签发配置」，按顺序填写 1 到 100 个域名，第一项为主域名，其他项与主域名进入同一张证书的 SAN。可以跨注册域填写，须能完成每一项的验证。通配域名使用 DNS-01。域名转小写并去掉末尾的点后不能重复。

选择 DNS-01 时，在「DNS 凭据」中按凭据名称或服务商搜索，选中后自动确定服务商。若列表中没有合适的凭据，打开「资源 → DNS 凭据」，为证书所属账号添加一份可管理全部验证记录的凭据。返回签发配置，点击「刷新列表」后选择。HTTP-01 无需 DNS 凭据。

动态 DNS、SSL证书签发和域名续签共用[DNS 凭据](management-api.md#动态-dns-与-dns-凭据)。轮换密钥时只需在资源页修改对应凭据，下一次签发会读取新值。旧版配置中单独保存的加密凭据仍可用于执行原任务，首次编辑并保存 DNS-01 配置时须选择共享凭据。

保存只更新配置。检查主域名、域名总数和验证方式后，点击「执行签发」。成功后按到期时间安排续签。修改配置后须再次确认执行，停用签发会取消后续调度。

签发不会创建域名或改变关联。在「域名管理」添加或编辑域名时可选择同一账号的证书。已签发的证书必须覆盖该域名。执行签发时会检查所有已关联域名，成功后才会部署新证书。已有域名的独立续签策略请先核对，避免重复下单。

## 签发机构

管理员在「资源 → 域名管理 → 全局签发设置」配置默认机构。打开某个域名的「管理证书 → 自动签发与续签 → 配置签发」或「编辑续签配置」，在「签发机构」中选择「继承全局设置」或「单独设置」。继承时使用签发任务执行时的全局机构和外部账户绑定（EAB）。单独设置时，该域名使用自己的机构配置和 EAB。

| `issuer` | 默认 ACME v2 目录 | EAB |
| --- | --- | --- |
| `letsencrypt` | `https://acme-v02.api.letsencrypt.org/directory` | 不支持 |
| `letsencrypt_staging` | `https://acme-staging-v02.api.letsencrypt.org/directory` | 不支持 |
| `actalis` | `https://acme-api.actalis.com/acme/directory` | 必填 |
| `digicert` | `https://acme.digicert.com/v2/acme/directory` | 必填 |
| `globalsign` | `https://emea.acme.atlas.globalsign.com/directory` | 必填 |
| `google` | `https://dv.acme-v02.api.pki.goog/directory` | 必填 |
| `sectigo` | `https://acme.sectigo.com/v2/DV` | 必填 |
| `sslcom` | `https://acme.ssl.com/sslcom-dv-rsa` | 必填 |
| `zerossl` | `https://acme.zerossl.com/v2/DV90` | 可选，见下文邮箱说明 |
| `litessl` | `https://acme.litessl.com/acme/v2/directory` | 必填 |
| `custom` | 填写 HTTPS 目录 | 按机构要求 |

- `directory_url` 默认留空，使用上表目录。DigiCert、GlobalSign、Sectigo 和 SSL.com 可指定所属服务商域名下的账户或租户目录，限定 HTTPS 443。其余预置项使用固定目录。选择 `custom` 时须填写可信的完整 HTTPS 目录，可指定其他端口。地址最多 2048 字节，不得带用户信息、查询或片段。 自定义目录禁用 `acme.zerossl.com`，使用该服务时选择 ZeroSSL 预置项。
- `order_timeout_seconds` 为订单超时，30–420 秒，默认 420 秒。测试环境的证书不受普通浏览器信任。生产和测试应分别部署，启用 `--acme-staging` 的实例不会向生产机构下单。
- `proxy_id` 可选，引用「系统 → 代理配置」中已登记的 HTTP、HTTPS、SOCKS5 或 SOCKS5H 代理。留空时直连。代理只用于服务端访问 ACME 机构接口，HTTP-01 的验证请求仍由公网直接访问挑战入口。代理失效时不会自动切换到未选择的代理，请先修复或更换系统代理。
- 手动 EAB 包含机构提供的 `kid`（1–256 个字符）和 `hmac`（1–1024 个 Base64URL 字符）。更换机构或目录时请重新配置，新目录不会沿用旧 EAB。**选择 ZeroSSL 且未填写 EAB 时，首次注册会将 ACME 联系邮箱提交给 ZeroSSL，以获取 EAB。** 选择付费或租户目录前，先确认账户权限、额度及服务条款。

## 多域名证书

在主域名的签发策略中使用 `options.additional_domains` 添加最多 99 个不同的附加域名。加上主域名，每张证书最多覆盖 100 个域名。全部域名须已登记且属于同一账号。只要有一个通配域名，整组都须选择 DNS-01。DNS 凭据需能管理全部验证记录。选择 HTTP-01 时，每个域名均需通过公网 80 端口完成验证。

例如主域名为 `example.com`，可用 `"additional_domains": ["www.example.com", "*.apps.example.com"]` 申请同一张证书。签发成功后，整组域名一起发布并共用同一套证书和私钥。请在主域名维护该组的策略，避免不同策略重复包含同一域名。

## 私钥来源和算法

| 私钥来源 `key_source` | 行为 |
| --- | --- |
| `random` | 默认。每次签发生成新私钥。 |
| `reuse` | 复用当前域名证书的私钥，要求已有当前证书。 |
| `custom` | 提供自己的未加密 PEM 私钥，最多 16 KiB。 |

| `key_algorithm` | 站点密钥 |
| --- | --- |
| `EC384` | ECDSA P-384，默认。当前内置签发器使用此算法 |
| `EC256` | ECDSA P-256，内置签发支持 |
| `RSA2048` | RSA 2048 位 |
| `RSA3072` | RSA 3072 位 |
| `RSA4096` | RSA 4096 位 |
| `RSA8192` | RSA 8192 位 |

以上六档适用于自动签发和手动上传。复用或自定义私钥时，所选算法、曲线或位数须与实际私钥一致。支持未加密 PKCS#8、EC SEC1 和 RSA PKCS#1 私钥。机构或账户产品可能限制算法和位数，尤其是大尺寸 RSA。支持配置某一档并不保证所选机构接受其申请。

## 高级选项

| 管理台字段 | `options` 字段和行为 |
| --- | --- |
| 证书有效期 | `validity_hours`，1–8760 小时。留空使用机构默认值。实际有效期以签发证书为准。 |
| 首选证书链 | `preferred_chain`，最多 128 个可见 ASCII 字符，允许内部空格。仅在机构提供相应备选链时生效。 |
| ACME 配置文件 | `profile`，机构支持的配置名称，1–64 个字母、数字、下划线、点或短横线。 |
| 关闭通用名称 | `omit_common_name` 默认 `true`，申请时省略 CN，域名仍写入 SAN。 |
| 禁用续签建议 | `disable_ari` 默认 `true`。设为 `false` 后尝试获取机构的 [RFC 9773 续签建议](https://www.rfc-editor.org/rfc/rfc9773.html)，只允许提前本地续签计划。建议不可用时沿用本地计划。 |

有效期和配置名称是发给机构的申请参数。机构可能忽略或拒绝不支持的设置。首次使用时可留空，确认机构产品说明后再指定。提前续签天数和到期告警天数仍[分别配置](examples.md#申请和续签)。

### 仅 DNS-01 使用的参数

HTTP-01 请省略以下设置，公网验证入口见[部署说明](../../deploy/README.md#业务证书自动签发)。通配域名必须采用 DNS-01。[16 家 DNS 服务商和凭据](reference.md#acme-验证方式和凭据)

| 管理台字段 | `options` 字段和行为 |
| --- | --- |
| DNS 解析服务器 | `dns_resolvers`，最多 10 个解析器，可填写单播 IPv4 地址或 `udp://`、`tcp://`、`tls://`、`dot://`、`https://`、`doh://`、`quic://`、`doq://` 地址。选择系统代理且没有 DoH 解析器时，使用阿里 DNS（223.5.5.5 对应的 DoH 服务）和 Cloudflare DoH 作为备用。 |
| 等待时间 | `dns_wait_seconds`，1–300 秒。填写后改用固定等待，跳过全部 TXT 记录传播检查。等待过短可能导致验证失败。 |
| 超时时间 | `dns_timeout_seconds`，1–300 秒，仅用于查询权威 DNS 服务器。 |
| TTL | `dns_ttl_seconds`，1–86400 秒，设置验证 TXT 记录的 TTL。Cloudflare 至少 120 秒，GoDaddy v3 至少 600 秒，Porkbun、Linode 和 Gandi 至少 300 秒。服务商和套餐还可能有其他限制。 |
| 禁用 CNAME | `disable_cname` 默认 `false`。启用后停止跟随验证记录的 CNAME，使用 DNS 委派时应保留默认值。 |

## 自动重试

一张包含多个 SAN 的 ACME 订单由机构整体判定，协议不允许在同一张订单里单独重置某一个失败授权。服务端会保留同一组域名重新创建订单，机构通常会复用已经变为 `valid` 的授权，只重新验证失败或尚未生效的域名，因此不会主动为已通过的域名重复写入挑战。每次失败的任务按 5 分钟起步、指数退避并加入抖动，最长等待 6 小时，避免连续请求触发机构限流。机构返回的重试时间优先于本地间隔。`max_retries` 控制整组订单的最大尝试次数，任务租约和并发槽位还会限制同时运行的签发数量。

每条签发策略的 `options.max_retries` 可设为 0–10，默认 5。首次签发不计入重试次数。设为 0 时失败后停止自动重试，默认值允许一轮最多尝试 6 次。

每次失败后，下一次重试的基础等待时间从 5 分钟开始翻倍，上限 6 小时，每次另加 0–59 秒。默认的 5 次重试分别以 5、10、20、40、80 分钟为基础间隔，从上一次失败计算。

用尽重试次数后，策略状态为 `exhausted`，`next_attempt_at` 为 `null`。查看签发日志并处理失败原因后，可手动发起一轮新的签发。手动操作仍受 5 分钟冷却时间限制。每次尝试的结果见日志，重试额度见域名策略。

## 签发日志和 TXT 清理

在「资源 → 域名管理 → 管理证书（或查看证书）→ 签发日志」按结果筛选、仅查看 TXT 清理异常或展开单条详情。可手动刷新，任务处理中每 5 秒自动刷新。每个主域名保留最近 50 次签发记录，按开始时间倒序显示。同账号下仍属于该证书组的域名可查看主域名日志。删除主域名时关联日志一起删除。

签发结果和 TXT 清理结果分别判断。签发成功（`issued`）时即使清理出现警告，已发布的证书仍可使用。签发状态还包括执行中（`running`）、失败（`failed`）、已被新任务或配置取代（`superseded`）和中断（`interrupted`）。超过 10 分钟仍未写入完成结果的任务显示为中断。可通过阶段、原因、实际机构和下次尝试时间判断下一步操作。

| `cleanup` | 处理方式 |
| --- | --- |
| `not_needed` | HTTP-01 或尚未创建 DNS 验证记录，无需清理。 |
| `pending` | 清理进行中，稍后刷新。 |
| `completed` | 内置 ACME 清理流程正常结束。DNS 缓存可能暂时保留旧值。 |
| `failed`、`unconfirmed` | 清理失败或结果未确认，需在 DNS 服务商处复核。 |

DNS-01 正常结束或验证失败时，内置 ACME 流程会尝试清理验证 TXT。服务端被强制终止时可能留下记录。遇到失败或未确认时，请核对签发时间、域名和 DNS 服务商的变更记录，检查 `_acme-challenge` 实际位置及 CNAME 委派目标。确认相关订单已停止后，只删除明确属于本次订单的残留 TXT 值。其他订单可能共用同一名称，请勿删除整组记录。无法确认归属时保留记录并向 DNS 管理员核实。

## 管理 API 示例

管理员通过 `GET /api/v1/acme-settings` 读取全局 `authority`、`revision` 和 `eab_configured`。向同一路径发起 PUT 时提交读取到的 `revision` 和 `authority`。机构及目录不变时，省略顶层 `eab` 可保留原值，传 `null` 清除。必须提供 EAB 的机构不能保存为缺少 EAB 的状态。

下面是[域名续签请求](management-api.md#业务证书与续签)的补充字段。示例仅为该域名选择 Let’s Encrypt 测试目录和 ECDSA P-384，不影响其他域名。设 `options.authority` 为 `null` 即可继承全局设置。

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

首次保存未传 `options` 时采用默认设置，后续更新省略整个 `options` 会保留现有配置。域名级顶层 `eab` 仅用于单独设置的签发机构。顶层 `custom_private_key_pem` 仅用于自定义私钥。管理接口通过 `eab_configured`、`custom_key_configured` 表示材料是否已保存，不回传密钥值。
