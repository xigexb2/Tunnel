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
| 系统管理 | 使用具有对应权限的登录会话。GeoX、系统下载代理与备份由系统管理员管理。 |
| 敏感操作 | 按接口要求提交确认信息。需要二次密码校验的操作同时检查账号权限和资源归属。 |

具有客户端查询权限的账号可以用已保存的登录会话查询其可访问的客户端。以下命令读取已保存的 Cookie 文件。请将该文件的读取权限限定为运行账号。

```sh
curl --fail-with-body --cookie ./session.cookies 'https://console.example.com/api/v1/clients'
```

## 响应与实时数据 {#responses-and-events}

管理 API 的统一错误体包含 `code`、`trace_id`、`error` 和 `field_errors`。使用 HTTP 状态码和 `code` 处理错误，排查时保留 `trace_id`。各端点的请求字段、返回状态和操作权限以运行版本的契约及权限配置为准。

运行状态可通过 `GET /api/v1/status` 查询。管理台快照可从 `GET /api/v1/events` 订阅，响应为 `text/event-stream`。使用该流时按契约处理 `reset` 和 `snapshot_limit`，后者提示回到普通查询接口。 [权限实现](../../crates/tunnel-management/src/role_permissions/) · [接口生成源码](../../crates/tunnel-management/src/openapi.rs)

## 备份任务

备份接口要求系统管理员登录会话。`GET /api/v1/system/backup` 返回策略、归档记录和最近一次恢复状态。`POST /api/v1/system/backup/settings` 可提交完整设置，也可指定 `section` 单独更新 `schedule` 或 `storage`。创建或恢复任务返回 `202 Accepted`，随后从查询接口确认任务最终状态。恢复请求还需核对当前管理员密码。维护期间连接会中断，可等网关恢复后重新查询。 [管理台操作](operations.md#备份与恢复) · [备份接口契约](../../crates/tunnel-management/src/openapi/backup/mod.rs)
