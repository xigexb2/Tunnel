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

## 业务路由

用 `GET /api/v1/public-routes/ports` 查询当前账号可选的共享端口，`GET /api/v1/public-routes` 查询路由和监听状态。新建时向 `POST /api/v1/public-routes` 提交 `config`，更新时向 `PUT /api/v1/public-routes/{id}` 提交 `config` 和当前 `revision`。

[Web 反向代理](reference.md#web-反向代理)使用 `config.kind: "http"`，通过 `target` 和 `backends[].target` 指定回源协议。设置 `config.provider: "server"` 选择[服务器直连](reference.md#服务器直连)。有资源配置权限的普通账号可以管理已授权的路由。域名登记与证书上传由管理员完成。[Nginx 与 Pingora YAML 转换](examples.md#导入和导出-web-路由)在浏览器中执行，保存路由时提交结构化配置。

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

## 恢复过期设备证书

`POST /api/v1/clients/{id}/certificate/recover` 为当前账号所属且仍可接入的设备签发恢复 ZIP。设备的活动证书须已过期。请求要求 `clients.key` 和 `rotation.manage` 权限，每次操作都需通过凭据挑战提交本次双因素动态码或当前密码。成功响应为 `application/zip`，恢复证书在原设备完成双向认证后生效。设备不存在或不属于当前账号时返回 `404`。证书仍有效、设备禁止接入或证书代次变化时返回 `409`。 [证书恢复步骤](operations.md#证书轮换) · [接口契约](../../crates/tunnel-management/src/openapi/access.rs)

## MQTT 中继状态

`GET /api/v1/mqtt-relays` 返回当前账号可见的分页中继列表。`enabled` 表示配置状态。已启用中继的 `activity` 返回 `online_devices`、`waiting_devices`、`connecting_devices`、`retrying_devices`，以及 `observed_at`、`last_connected_at` 和 `last_failure`。停用时 `activity` 为 `null`。时间字段采用 Unix 秒，异常包含 `stage` 和 `at`。各时间和最近异常允许为空。 [MQTT 接口契约](../../crates/tunnel-management/src/openapi/access.rs)
