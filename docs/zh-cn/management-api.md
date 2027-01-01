# 管理 API

[文档首页](README.md) · [English](../en/management-api.md) · [领证指南](setup.md)

## 获取接口契约 {#openapi-contract}

服务端管理入口通过 `GET /api/v1/openapi.json` 提供当前运行版本的 OpenAPI 3.1 契约。浏览器或脚本可使用前置 Nginx 的 HTTPS 域名访问。受信网络内也可通过网关 `9650/TCP` 的 HTTP 入口访问。该端点可直接读取。

本机有对应版本的服务端程序时，可以离线导出同一份契约。以下命令适用于 POSIX shell 或 PowerShell 7。

```sh
./server export-openapi > openapi.json
```

Windows 可用 `./server.exe`。契约的 `servers[0].url` 为 `/api/v1`，因此 `paths` 中的 `/clients` 对应 `GET /api/v1/clients` 等实际请求。设备首次领证是独立的 `9650/UDP` HTTP/3 接口，配置见领证指南。

## 登录会话与权限 {#authentication}

| 使用场景 | 请求方式 |
| --- | --- |
| 管理控制台和 API | 登录后发送 `xigexb_session` Cookie。需要请求校验的写操作还须发送 `X-Xigexb-Request: 1`。 |
| 系统管理 | 管理员 `admin` 管理用户账号、用户角色授权、GeoX、系统下载代理和备份。 |
| 敏感操作 | 启用双因素认证时用动态码确认。其他账号使用当前密码。接口继续检查账号权限和资源归属。 |

管理员可用 `GET /api/v1/role-permissions` 读取用户角色配置。角色明细的 `default_enabled` 为 `false`，默认授权为空。用 `PUT /api/v1/role-permissions/user` 同时提交 `enabled`、`grants` 和读取时取得的 `revision`。角色停用期间，用户无法登录或使用已有会话。单个账号的启停独立管理。

具有客户端查询权限的账号可以用已保存的登录会话查询其可访问的客户端。以下命令读取已保存的 Cookie 文件。请将该文件的读取权限限定为运行账号。

```sh
curl --fail-with-body --cookie ./session.cookies 'https://console.example.com/api/v1/clients'
```

## 动态 DNS 与 DNS 凭据

在「资源 → DNS 凭据」统一保存服务商认证信息。动态 DNS 任务、SSL证书签发和域名续签可引用同一账号的凭据。列表只返回元数据。修改凭据时重新填写密钥，后续任务读取更新后的值。

- `GET /ddns/credentials` 查询当前账号的凭据。用 `POST /ddns/credentials` 提交 `credential_id`、`provider` 和[服务商要求的 `credentials` 字段](reference.md#acme-验证方式和凭据)。新建时省略 `revision`，修改时提交上次读取的版本字符串。编号和服务商不可修改，重复新建或版本冲突返回 409。
- `DELETE /ddns/credentials/{id}` 删除凭据。动态 DNS 任务、SSL证书签发配置或域名续签策略仍引用该凭据时返回 409。先移除引用或改选其他凭据，再删除。

## 业务路由

用 `GET /api/v1/public-routes/ports` 查询当前账号可选的共享端口，`GET /api/v1/public-routes` 查询路由和监听状态。新建时向 `POST /api/v1/public-routes` 提交 `config`，更新时向 `PUT /api/v1/public-routes/{id}` 提交 `config` 和当前 `revision`。

[Web 反向代理](reference.md#web-反向代理)使用 `config.kind: "http"`，通过 `target` 和 `backends[].target` 指定回源协议。设置 `config.provider: "server"` 选择[服务器直连](reference.md#服务器直连)。有资源配置权限的普通账号可以管理已授权的路由。域名登记与证书上传由管理员完成。[Nginx 与 Pingora YAML 转换](examples.md#导入和导出-web-路由)在浏览器中执行，保存路由时提交结构化配置。

### 端口资源实际状态

管理员通过 `GET /api/v1/port-resources/entries` 分页读取端口资源。`occupation` 查询参数支持 `available`、`allocated`、`used`、`occupied`、`tcp`、`udp` 和 `free`。`usage`、`tcp_usage` 与 `udp_usage` 返回端口的实际状态，含义保持互斥。

| 状态 | 含义 |
| --- | --- |
| `available` | 端口未分配给穿透业务，当前可以绑定。 |
| `allocated` | 端口已经分配给穿透业务，但 Tunnel 当前还没有监听。 |
| `used` | Tunnel 自身正在监听该端口。 |
| `occupied` | 端口无法绑定，检测到被 Tunnel 以外的程序占用。 |

端口同时存在多个协议状态时，`usage` 按 `occupied`、`used`、`allocated`、`available` 的顺序汇总。`tcp_usage` 和 `udp_usage` 用于查看各协议的独立状态，`udp_usage` 按接口契约允许为 `null`。

## 业务证书与续签

管理员可管理独立 SSL证书和已登记域名的续签策略。管理台的「全局签发设置」和「域名续签与历史」均位于「资源 → SSL证书」。「域名管理」的证书设置只用于选择关联证书。以下接口使用 `/api/v1` 前缀。

| 方法和路径 | 用途 |
| --- | --- |
| `GET /public-certificates` | `items` 列出 SSL证书。`status` 为[证书状态](acme.md#证书状态与续签时间)，`expires_at` 和 `renewal_at` 分别为到期时间和计划续签时间，均为 Unix 秒，无对应时间时为 `null`。 |
| `POST /public-certificates` | 创建时提交 `name`、`owner`、`source` 和 `enabled`。证书类型 `source` 仅可选 `manual`（手动上传）或 `acme`（自动签发）。 |
| `PUT /public-certificates/{id}` | 提交 `name`、`enabled`、原 `source` 和当前 `revision`。使用账号与类型不可更改。禁用后禁止新关联，已有域名继续使用。 |
| `PUT /public-certificates/{id}/material` | 仅供 `manual` 类型。提交[完整 PEM 证书链](examples.md#上传和下载) `certificate_pem`、匹配的未加密 PEM 私钥 `private_key_pem` 和当前 `revision`。返回 `id`、`fingerprint` 和到期时间 `expires_at`。 |
| `POST /public-certificates/{id}/verify-domains` | 提交 `{"domains":["app.example.com","www.example.com"]}`，一次校验 1–100 个域名。返回当前证书的 `fingerprint` 和 `items`，每项含 `domain` 以及布尔值 `matched` 和 `exact`。 |
| `POST /public-certificates/{id}/download` | 在加密凭据挑战中提交列表中的 `fingerprint` 和当前账号的 `password` 或双因素 `code`，返回 [`application/gzip` 证书包](examples.md#上传和下载)。 |
| `GET /public-certificates/{id}/issuance` | 管理员读取 `acme` 类型的签发配置和任务状态，`config.credential_id` 为所选凭据编号。 |
| `GET /public-certificates/{id}/issuance/credentials` | 列出证书所属账号下可用于 DNS-01 的凭据。 |
| `PUT /public-certificates/{id}/issuance` | 提交有序的 `domains`（1 到 100 项，主域名在首位）、`provider`、`enabled`、`email`、`renew_before_days`、`revision`，DNS-01 另填 `dns_provider` 和 `credential_id`。初始版本填 0。保存不会下单。 |
| `POST /public-certificates/{id}/issuance/run` | 管理员仅提交已保存的 `revision`，启动签发和后续自动续签。 |
| `PUT /public-domains/{host}/certificate-binding` | 用 `expected_certificate_id` 指定预期的原关联，`certificate_id` 指定新证书，传 `null` 解除关联。 |
| `GET /public-domains/{host}/renewal` | 读取签发组件可用性 `available` 和域名策略 `policy`，`policy.credential_id` 为所选凭据编号。 |
| `GET /public-domains/{host}/renewal/credentials` | 列出域名所属账号下可用于 DNS-01 的凭据。 |
| `GET /public-domains/{host}/renewal/logs` | 按续签策略的读取权限返回 `items`。包括 Unix 秒时间、实际机构、验证方式、域名数、算法、阶段、签发和[清理结果](acme.md#签发日志和-txt-清理)、原因及下次尝试时间。日志不含原始 ACME 响应、凭据、命令行或挑战令牌。 |
| `PUT /public-domains/{host}/renewal` | 首次保存使用 `revision: 0`，后续修改使用读取到的当前版本。 |
| `POST /public-domains/{host}/renewal/run` | 提交当前 `revision`，为启用的策略调度一次签发。正在签发或处于 5 分钟冷却期时可能返回 429。 |
| `DELETE /public-domains/{host}/renewal?revision={revision}` | 删除策略并解除凭据引用，共享 DNS 凭据保留。 |
| `GET /public-domains/{host}/certificate/history` | 按新到旧列出最多 5 份历史记录，不含当前证书。 |
| `POST /public-domain-certificates/fullchain` | 提交 `host` 和证书 `fingerprint`，下载 `fullchain.pem`。 |
| `POST /public-domain-certificates/private-key` | 使用挑战加密提交 `host`、`fingerprint` 和当前管理员的 `password` 或双因素 `code`，下载 `privkey.key`。 |

域名可暂不关联证书。选择或更换证书时，服务端校验同一账号下当前有效的实际证书是否覆盖域名。手动替换证书或发布新签发结果时，证书须覆盖全部已关联域名。证书名称和待签发清单不参与匹配。

下载独立 SSL证书前确认 `downloadable` 为 `true` 且有 `fingerprint`。下载期间证书发生变化时返回 409，请刷新列表并重新核对指纹。

[域名校验](acme.md#校验证书域名)只检查返回指纹对应的证书，不触发 ACME 验证或签发。`exact: true` 表示 SAN 中明确列出了查询名称。`matched: true` 且 `exact: false` 表示由通配符覆盖。`matched: false` 表示证书未覆盖该名称。

域名的完整证书链和私钥下载接口默认只查当前证书。下载历史版本时，额外提交 `historical: true` 和对应历史指纹。下载范围仅限业务证书，不含 Tunnel 根 CA 和设备身份材料。证书变更导致指纹冲突时，重新读取元数据，确认所选证书后再下载。

通过 `GET /api/v1/acme-settings` 和 `PUT /api/v1/acme-settings` 管理全局签发机构。域名请求中的 `options` 可设置私钥来源、算法、DNS 参数及机构覆盖。[高级参数与 EAB 规则](acme.md#管理-api-示例)

`authority.proxy_id` 可选，引用「系统 → 代理配置」中登记的 HTTP、HTTPS、SOCKS5 或 SOCKS5H 代理。留空时直连。该代理只用于服务端访问 ACME 机构接口，HTTP-01 验证仍要求公网直接访问挑战路径。域名级 `options.authority.proxy_id` 可覆盖全局选择。

`options.max_retries` 限定每轮首次签发失败后的[自动重试次数](acme.md#自动重试)，范围 0–10，默认 5。策略耗尽时 `status` 为 `exhausted`，`next_attempt_at` 为 `null`。冷却期结束后可通过 `POST /api/v1/public-domains/{host}/renewal/run` 开始新一轮。

首次通过 HTTP-01 签发时，向 `PUT /api/v1/public-domains/app.example.com/renewal` 提交以下配置，将域名和联系邮箱替换成自己的值。

```json
{
  "provider": "http01",
  "email": "ops@example.com",
  "enabled": true,
  "renew_before_days": 10,
  "revision": 0
}
```

两种 DNS-01 凭据列表都返回 `items`，每项含 `credential_id` 和 `provider`。例如选择编号为 `office-dns` 的 Cloudflare 凭据时，按下表填写对应的顶层字段。服务商名称以列表返回值为准。

| 配置 | `provider` | `dns_provider` | `credential_id` |
| --- | --- | --- | --- |
| SSL证书 DNS-01 签发 | `"dns01"` | `"cloudflare"` | `"office-dns"` |
| 域名 DNS-01 续签 | `"cloudflare"` | 省略 | `"office-dns"` |
| 两种配置的 HTTP-01 验证 | `"http01"` | 省略 | 省略 |

签发和续签接口均不接受 `credentials` 对象。使用旧版内置密文的 DNS-01 配置仍可执行，读取时 `credential_id` 为空。再次保存 DNS-01 配置时须选择共享凭据。

独立 SSL证书签发与域名续签都用 `renew_before_days` 设置提前续签天数（2–60 天，默认 10 天）。已有的 1 天域名策略保持原值，再次保存时需改为 2–60 天。告警事件 `public_domain_certificate_expiry` 使用 `policy.certificate_expiry_days` 设置提前提醒天数（1–90，默认 14），独立于签发策略。[管理台操作](examples.md#部署业务证书)

## 目标健康检查和告警规则

以下是 `health_check` 字段的示例值。其他协议和字段限制见[目标健康检查](reference.md#目标健康检查)。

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

此例沿用默认的 GET。即使收到 200，仍须满足[响应正文与探测耗时要求](operations.md#识别-http-200-时的业务异常)。改用 `"method": "HEAD"` 时移除两项正文条件。

| 更新接口 | 检查字段 | 省略字段时 |
| --- | --- | --- |
| `PUT /api/v1/native-route-backends/{path}` | `health_check`，同时提交 `backends` | 保留现有检查 |
| `PUT /api/v1/public-routes/{id}` | `config.health_check`，提交完整配置和 `revision` | 移除检查 |
| `PUT /api/v1/route-ingresses/{id}/paths/{path_id}` | `health_check`，提交路径配置和 `revision` | 保留现有检查 |

以上接口显式传 `null` 均可移除检查。更新原生映射时保留所需的全部后端，空数组会清空附加后端。 缺少配置编辑权限时，查询结果会隐藏检查路径、请求头、正文条件、证书校验名和 UDP 报文。

通过 `POST /api/v1/alert-rules` 创建[告警规则](operations.md#设置告警规则)。`event_type` 为 `native_target_unhealthy` 时，`resource` 填原生映射的 `path`。为 `public_target_unhealthy` 时填业务路由 ID，WebSocket 转换路径填该路径对应的路由 ID。省略 `resource` 时匹配当前账号下该类资源。用 `fire_after_secs`、`recover_after_secs` 设置额外等待时间。`GET /api/v1/alerts` 查看告警实例，`GET /api/v1/notification-deliveries` 查看投递记录。

## 双因素认证 {#two-factor-authentication}

账号双因素认证采用 RFC 6238 TOTP。动态码为 6 位 ASCII 数字，每 30 秒更新。启用后，服务端先验证密码，再验证动态码或一次性恢复码。两项均通过后服务端创建会话。

| 请求 | 用途 |
| --- | --- |
| `GET /api/v1/two-factor` | 查询当前账号的绑定状态。 |
| `POST /api/v1/two-factor/setup` | 验证当前密码并生成待确认的密钥。 |
| `POST /api/v1/two-factor/enable` | 验证动态码、完成绑定并在本次响应的 `recovery_codes` 中返回 10 枚一次性恢复码。 |
| `DELETE /api/v1/two-factor` | 验证动态码并解除绑定。 |

`POST /api/v1/login` 可通过 `recovery_code` 使用一枚恢复码。可选的 `reset_two_factor` 为真时，同一次登录会消费该码并清除旧绑定及关联的其余恢复码。写请求使用一次性凭据挑战的加密信封。敏感操作按当前账号状态选择验证器动态码或当前密码，字段以各接口的 OpenAPI 契约为准。改密、管理用户账号、变更设备接入状态、撤销设备身份、下载证书和恢复备份均需要验证。仅未启用双因素认证的账号可以在同一登录会话内短时复用证书下载的密码确认。

## 响应与实时数据 {#responses-and-events}

管理 API 的统一错误体包含 `code`、`trace_id`、`error` 和 `field_errors`。使用 HTTP 状态码和 `code` 处理错误，排查时保留 `trace_id`。各端点的请求字段、返回状态和操作权限以运行版本的契约及权限配置为准。

运行状态可通过 `GET /api/v1/status` 查询。管理台快照可从 `GET /api/v1/events` 订阅，响应为 `text/event-stream`。使用该流时按契约处理 `reset` 和 `snapshot_limit`，后者提示回到普通查询接口。 [权限实现](../../crates/tunnel-management/src/role_permissions/) · [接口生成源码](../../crates/tunnel-management/src/openapi.rs)

## 客户端资源快照

以下接口只返回当前账号可见客户端的最新样本。客户端离线、尚未上报或距离最近一次有效上报超过 45 秒时，`resources` 为 `null` 或省略。单项指标无法获取时该值为 `null`。

| 接口 | 快照位置 |
| --- | --- |
| `GET /api/v1/clients` | `items[].resources` |
| `GET /api/v1/clients/options` | `[].resources` |
| `GET /api/v1/events` | SSE 快照内的 `clients[].resources` |

下例为 `resources` 对象。CPU 按容器的 0.5 核配额统计，内存按可见主机统计，内存和磁盘使用率分别为 50% 和 25%。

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

- `received_at_ms` 是服务端接收时的 Unix 毫秒时间戳。`deployment` 取 `native`、`container` 或 `unknown`。`cpu_scope` 和 `memory_scope` 分别取 `host`、`cgroup` 或 `unknown`。
- `cpu_percent` 为 0–100 的百分数。`cpu_cores` 可为小数，须大于 0 且不超过 65536。内存与磁盘的已用量、总量分别成对返回或同时为空。容量为整数字节，总量大于 0，已用量不超过总量。磁盘对应客户端当前工作目录所在的文件系统。
- 创建[客户端资源告警](operations.md#设置客户端资源告警)时，`event_type` 使用 `client_cpu_usage`、`client_memory_usage` 或 `client_disk_usage`。`resource` 为客户端 ID，省略时覆盖当前账号全部客户端。`policy.metric` 下的 `trigger`、`recovery`、`window_secs`、`min_samples` 分别指定触发百分比、恢复百分比、窗口秒数和最少有效样本数。

## 客户端登记与部署

- `GET /api/v1/clients/types` 返回当前可创建的协议类型。新建客户端时将 `client_type` 设为 `native`、`frp` 或 `neutrino`，省略时按原生客户端登记。网关在创建时检查当前协议开关。
- `GET /api/v1/clients/{id}/deployment/options` 返回当前实例可用的部署选项。通过凭据挑战提交 `POST /api/v1/clients/{id}/deployment`。请求体中的 `artifact` 可填 `preview`、`file`、`bundle`。预览返回配置文件名、正文和文件清单。下载单个文件时，`file` 填清单中的完整相对路径。打包或下载中微子 JKS 时提供 `jks_password`。
- FRP 实例通过 `POST /api/v1/clients/{id}/frp-certificate` 管理证书。查询指纹和下载已有证书需要 `clients.key` 权限。签发、导入、吊销以及下载部署包时的首次自动签发还需要 `clients.configure` 权限。变更时使用上次查询得到的 `expected_fingerprint` 防止覆盖刚轮换的证书。通过 `GET /api/v1/clients/{id}/frp-proxies` 查询当前已注册的代理。
- 通过 `GET /api/v1/clients/{id}/neutrino-mappings` 获取该实例的映射和当前修订号。用 `PUT` 提交修改时携带该修订号。并发修改发生后先重新读取，再合并并保存。

## 备份任务

备份接口要求系统管理员登录会话。`GET /api/v1/system/backup` 返回策略、归档记录和最近一次恢复状态。`POST /api/v1/system/backup/settings` 可提交完整设置，也可指定 `section` 单独更新 `schedule` 或 `storage`。

| 请求 | 行为 |
| --- | --- |
| `POST /api/v1/system/backup/records` | 提交手动备份，返回 `202 Accepted`。从查询接口确认任务结果。 |
| `GET /api/v1/system/backup/records/{id}/download` | 返回已完成的 `.tar.gz`，包含数据库逻辑导出与完整性清单。 |
| `DELETE /api/v1/system/backup/records/{id}` | 删除存储对象及其记录，返回 `200` 和 `{"ok":true}`。任务运行中返回 `409`，对象存储删除失败时返回 `503` 并保留记录。 |
| `POST /api/v1/system/backup/records/{id}/restore` | 确认身份后提交覆盖恢复，返回 `202 Accepted`。恢复请求须提交动态码，未启用双因素认证时提交当前密码。等网关恢复后重新查询任务。 |

[管理台操作](operations.md#备份与恢复) · [备份接口契约](../../crates/tunnel-management/src/openapi/backup/mod.rs)

## 运维操作

| 请求 | 行为 |
| --- | --- |
| `GET /api/v1/active-links` | 按 `kind`、`path` 或 `keyword` 分页查询当前账号的活动链路。响应的 `sampled_at` 为 Unix 毫秒。 |
| `GET /api/v1/active-links/{id}` | 查询单条链路的端点、状态、流量与限速。 |
| `PUT /api/v1/active-links/{id}/bandwidth` | 设置单条链路的 `ingress`、`egress` 附加限速。对应方向为 `null` 时恢复原有限速策略。 |
| `DELETE /api/v1/active-links/{id}` | 断开指定链路。对应映射仍接收新连接。 |
| `POST /api/v1/notification-channels/{id}/test` | 使用已保存的渠道配置排队发送测试通知，返回 `202` 和 `operation_id`。用 `GET /api/v1/notification-deliveries` 按 `channel_id` 和 `event_type=channel_test` 查看投递。 |
| `GET /api/v1/login-security/ban-rules/test?ip=<IP>` | 由系统管理员查询指定 IP 命中的当前有效规则。结果位于 `matches`。 |

公开业务路由的链路操作要求 `public.manage`，其他链路要求 `mappings.edit`。限速与断开均作用于指定的连接。 [链路接口契约](../../crates/tunnel-management/src/openapi/mappings/activity.rs) · [通知接口契约](../../crates/tunnel-management/src/openapi/notifications.rs) · [封禁规则接口契约](../../crates/tunnel-management/src/openapi/login_security.rs)

### 连接活动日志

活动日志接口提供历史连接的分页列表、单条详情和安全组范围查询。查询条件包括来源 IP 或 CIDR（例如 `192.168.0.0/16`）、时间范围、穿透业务、映射路径、协议、目标客户端或服务器直连、安全动作和连接状态。返回值包含来源地址及 GeoX 归属、发起/建立/断开时间、持续时长、上行和下行字节数、UDP 数据报数量、命中安全组规则和断开原因。被安全组拦截的请求也会返回，建立时间为空。

活动日志遵循当前账号的映射和安全组权限。系统管理员可在系统设置中调整保留天数，默认 30 天。实际路径、请求参数、分页字段和权限以运行中的 `GET /api/v1/openapi.json` 为准。字段说明和控制台操作见[连接活动日志](activity-logs.md)。

## 恢复过期设备证书

`POST /api/v1/clients/{id}/certificate/recover` 为当前账号所属且仍可接入的设备签发恢复 ZIP。设备的活动证书须已过期。请求要求 `clients.key` 和 `rotation.manage` 权限，每次操作都需通过凭据挑战提交本次双因素动态码或当前密码。成功响应为 `application/zip`，恢复证书在原设备完成双向认证后生效。设备不存在或不属于当前账号时返回 `404`。证书仍有效、设备禁止接入或证书代次变化时返回 `409`。 [证书恢复步骤](operations.md#证书轮换) · [接口契约](../../crates/tunnel-management/src/openapi/access.rs)

## MQTT 中继状态

`GET /api/v1/mqtt-relays` 返回当前账号可见的分页中继列表。`enabled` 表示配置状态。已启用中继的 `activity` 返回 `online_devices`、`waiting_devices`、`connecting_devices`、`retrying_devices`，以及 `observed_at`、`last_connected_at` 和 `last_failure`。停用时 `activity` 为 `null`。时间字段采用 Unix 秒，异常包含 `stage` 和 `at`。各时间和最近异常允许为空。 [MQTT 接口契约](../../crates/tunnel-management/src/openapi/access.rs)
