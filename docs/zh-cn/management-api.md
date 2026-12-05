# 管理 API

[文档首页](README.md) · [English](../en/management-api.md) · [领证指南](setup.md)

## 获取接口契约 {#openapi-contract}

服务端管理入口通过 `GET /api/v1/openapi.json` 提供当前运行版本的 OpenAPI 3.1 契约。浏览器或脚本可使用前置 Nginx 的 HTTPS 域名访问。受信网络内也可通过网关 `9650/TCP` 的 HTTP 入口访问。该端点可直接读取。

本机有对应版本的服务端程序时，可以离线导出同一份契约。以下命令适用于 POSIX shell 或 PowerShell 7。

```sh
./server export-openapi > openapi.json
```

Windows 可用 `./server.exe`。契约的 `servers[0].url` 为 `/api/v1`，因此 `paths` 中的 `/clients` 对应 `GET /api/v1/clients` 等实际请求。设备首次领证是独立的 `9650/UDP` HTTP/3 接口，配置见领证指南。

## 登录、项目与服务账号 {#authentication}

| 使用场景 | 请求方式 |
| --- | --- |
| 浏览器管理 | 登录后由浏览器发送 `xigexb_session` Cookie。需要安全校验的写操作还须发送 `X-Xigexb-Request: 1`。 |
| 浏览器中的项目资源 | 使用登录会话，发送 `X-Xigexb-Project: <项目 UUID>` 选择有权限的项目。 |
| 项目自动化 | 发送 `Authorization: Bearer <服务账号令牌>`。令牌已绑定项目，可省略项目头，显式发送时必须与令牌的项目一致。可访问的路由和写操作受账号权限限制。 |
| 系统和项目成员管理 | 使用满足相应权限的登录会话。GeoX、系统下载代理和备份属于个人空间的系统管理功能。 |
| 敏感操作 | 按对应操作的请求结构提交确认信息。通过二次密码校验的凭据操作仍受账号和项目权限限制。 |

例如，具有客户端查询权限的项目服务账号可以读取当前项目的客户端。先在本机安全设置 `TUNNEL_SERVICE_TOKEN`，再在 POSIX shell 中执行下列命令，并替换示例域名。

```sh
curl --fail-with-body 'https://console.example.com/api/v1/clients' \
  -H "Authorization: Bearer ${TUNNEL_SERVICE_TOKEN}"
```

## 响应与实时数据 {#responses-and-events}

管理 API 的统一错误体包含 `code`、`trace_id`、`error` 和 `field_errors`。使用 HTTP 状态码和 `code` 处理错误，排查时保留 `trace_id`。各端点的请求字段、返回状态和操作权限以运行版本的契约及权限配置为准。

运行状态可通过 `GET /api/v1/status` 查询。管理台快照可从 `GET /api/v1/events` 订阅，响应为 `text/event-stream`。使用该流时按契约处理 `reset` 和 `snapshot_limit`，后者提示回到普通查询接口。 [权限实现](../../crates/tunnel-management/src/role_permissions/) · [接口生成源码](../../crates/tunnel-management/src/openapi.rs)

## 备份任务

备份接口要求系统管理员的个人空间登录会话。`GET /api/v1/system/backup` 返回策略、归档记录和最近一次恢复状态。`POST /api/v1/system/backup/settings` 可提交完整设置，也可指定 `section` 单独更新 `schedule` 或 `storage`。创建或恢复任务返回 `202 Accepted`，随后从查询接口确认任务最终状态。恢复请求还需核对当前管理员密码。维护期间连接会中断，可等网关恢复后重新查询。 [管理台操作](operations.md#备份与恢复) · [备份接口契约](../../crates/tunnel-management/src/openapi/backup/mod.rs)
