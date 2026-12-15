# 运行与恢复

[文档首页](README.md) · [English](../en/operations.md)

## 通知模板

打开「通知 → 通知模板」即可预览钉钉、企业微信、飞书、Webhook 和 SMTP 邮件的内置模板，无需先创建渠道。选择事件，切换触发、恢复或渠道测试。预览只渲染样例，不会投递消息。

通知优先显示客户端、映射、域名或渠道名称。已有渠道可按场景编辑标题和正文，保存前先预览。邮件使用 HTML，机器人使用各自支持的 Markdown 或卡片，Webhook 使用 JSON。恢复默认仅清除所选渠道的对应自定义模板。

## 启动与验收

1. 服务端沿用原有启动配置与数据库，从数据库加载托管签发材料、通信口令和其他运行状态。客户端保留本地身份、登记密钥或 Broker 凭据。 [部署目录](../../deploy/README.md#数据和日志目录)
2. 从该节点的可信 HTTPS 管理入口打开管理台，检查「系统 → 系统设置 → 系统信息」，并读取 `GET /api/v1/openapi.json`。管理端 API 用于确认入口可用，设备控制连接与业务转发需分别验证。 [管理 API](management-api.md)
3. 在客户端主机运行 `client --config ./client.yml status`，查看本地进程和已确认的控制连接。再到「客户端 → 列表」核对在线状态。查看映射的已应用版本和监听状态，最后借助真实业务请求验证数据路径。 [客户端命令](reference.md#常用命令) · [排查示例](faq.md)
4. 已启用独立指标监听的部署可通过 `GET /healthz` 检查指标监听是否可用，通过 `GET /readyz` 检查数据库是否就绪。Prometheus 的 `GET /metrics` 使用指标专用 Bearer 口令。 [指标配置](reference.md#服务端配置)

从实际访问网络探测 HTTP 响应内容或 TCP 回显，确认请求已穿过业务映射。用 Prometheus 监控最近成功备份时间、耗时及失败状态。 [抓取配置、回包探针与告警规则](../../deploy/monitor/)

## 证书轮换

采用当前套件的网关和客户端证书默认每 6 小时轮换。在「资源 → 证书轮换」查看客户端、网关与密钥的当前状态。服务端可读取配置的根证书和根私钥时，可用同一根 CA 签发后继 Tunnel CA。如需离线签发，可用 `server issue-pki-successor` 签发后继 CA，将所得目录配置为 `TUNNEL_PKI_SUCCESSOR_DIR`，再在「网关与密钥」中启用。 [配置与命令参考](reference.md)

从此前的密码套件切换时，按全新安装部署并重新发证。 [全新安装](setup.md)

配置 `root` 的直连客户端可经 HTTP/3 接收同根签发的新 Tunnel CA。用证书 ZIP 部署的直连客户端可用 `web_ca` 指向部署根证书，实现同样的信任更新。默认仅信任 Tunnel CA 的直连客户端和 MQTT 客户端通过可信渠道接收新 `tunnel-ca.pem`，并加载更新后的配置。更换部署根 CA 时，先向客户端分发经管理员核验的新信任材料，再按重叠信任、启用签发链、核对设备、退役旧信任的顺序推进。 [证书部署](setup.md#生成根-ca) · [轮换实现](../../crates/tunnel-management/src/gateway_rotation/)

设备离线跨过证书有效期后，用 `client --config client.yml status` 查看身份状态。`recovering_identity` 表示客户端正在退避重试受信任的领证入口。`identity_expired` 时，由具有 `clients.key` 和 `rotation.manage` 权限的账号核对原设备，在「客户端 → 列表 → 证书」选择「恢复过期证书」。设备须已激活过证书，活动证书已过期且仍允许接入。每次签发或重新下载恢复 ZIP 都需要验证当前账号的双因素动态码，未启用双因素时使用当前密码。 [恢复接口](management-api.md#恢复过期设备证书)

按原接入方式将 ZIP 部署到原设备，保留原身份目录，更新 `certificate`、`certificate_key` 和 `tunnel_ca`。直连客户端保留同一 `client_key`，从根证书领证模式切换到恢复包配置时移除 `root`。运行 `client --config client.yml reload`，由网关确认控制连接后提交恢复身份。

## 备份与恢复

系统管理员在单网关部署中打开「系统 → 系统设置 → 备份」。备份要求网关独占数据库。普通备份在服务运行期间建立一致快照、压缩并写入目标存储。覆盖恢复会关闭网关监听，控制台、设备和业务连接会暂时中断。恢复时长取决于数据量和存储性能。 [维护锁与备份任务](../../apps/server/src/backup/job.rs)

1. 在「对象存储配置」填写 S3 兼容端点、区域、桶和凭据，按需设置前缀并测试连接。阿里云 OSS 标准地域端点自动使用桶域名。MinIO 等自建服务按部署配置选择寻址方式。配置完成后才会创建手动或定时备份。归档保存到 OSS。归档下载和恢复会核对大小及 SHA-256。保留历史归档时，确保记录对应的凭据仍能访问该对象。 [存储实现](../../apps/server/src/backup/service.rs) · [归档校验](../../apps/server/src/backup/archive.rs)
2. 在「定时备份」设置时间与保留天数，并从可搜索下拉列表选择时区。默认启用，每天北京时间 00:00 执行，保留 7 天。若到点时同一天内已有任务，等网关空闲后补跑。启动或修改计划后从下一个有效时刻开始。点击「手动备份」提交，等待记录完成后即可下载 `.tar.gz`。 [定时调度](../../apps/server/src/backup/schedule.rs)
3. 恢复时选择已完成的记录，先确认覆盖范围，再输入管理员的双因素动态码。未启用双因素认证的管理员输入当前密码。恢复要求归档使用同一数据库引擎和当前数据库结构。备份设置与业务数据回到归档时点，备份之后新增的业务记录会被清除，现有归档记录保留。网关重新上线后用恢复后的管理员凭据登录，检查最近一次恢复结果，核对客户端与业务映射。 [恢复流程](../../apps/server/src/backup/job.rs)

每份 `.tar.gz` 包含 SQLite、MySQL 或 PostgreSQL 专用数据库的完整 SQL 导出 `database.sql` 和完整性清单。托管证书、密钥和运行设置随数据库归档。`logs/` 是可清理的运行日志。备份索引保存在数据库，归档文件保存在 OSS。限制归档读取权限。单独备份启动配置、外部材料和 `root.pem`，将 `root.key` 加密后离线保管。 [数据库工具和存储说明](reference.md#备份与恢复)

恢复会将账号、双因素认证配置、设备及授权回到备份点。备份之后使用或废止的恢复码可能重新生效。重新开放入口前，复核并重新执行备份之后发生的停用和撤权。安全事件后的恢复使用隔离环境和受控恢复流程。 [受控恢复](#受控恢复)

### 删除备份

在备份记录的操作列选择「删除」并确认。网关使用该记录对应的存储配置删除原桶中的对象，成功后从数据库移除记录。对象已不存在时也会移除记录。若对象存储拒绝删除，记录会保留，检查原桶凭据和对象保留策略后可以重试。备份或恢复任务完成后才能手动删除。每次备份成功后，网关也会清理超过保留天数的归档。 [备份接口](management-api.md#备份任务)

### 对象存储端点与寻址

端点填写服务的 S3 API 根地址，区域填写服务要求的签名区域。使用对应存储桶的 S3 Access Key ID 和 Secret Access Key。远程端点使用 HTTPS，自建服务的私有 CA 需要纳入网关运行环境的信任库。路径风格将桶名放在 URL 路径里，桶域名风格将桶名放在主机名里。

| 存储服务 | 端点和区域 | 寻址 |
| --- | --- | --- |
| 阿里云 OSS | 例如 `https://oss-cn-chengdu.aliyuncs.com`，区域 `oss-cn-chengdu` | 标准地域端点自动使用桶域名 |
| AWS S3 通用桶 | `https://s3.<region>.amazonaws.com`，区域为存储桶所在地域 | 按桶与证书条件选择。[AWS 寻址说明](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html) |
| Cloudflare R2 | 账号的 S3 API 域名 `https://<account-id>.r2.cloudflarestorage.com`，区域 `auto` | 路径风格。[R2 S3 API](https://developers.cloudflare.com/r2/api/s3/api/) |
| Backblaze B2 | 控制台列出的 S3 端点和实际区域 | 路径风格或桶域名，凭据使用支持 S3 的 Application Key。[B2 S3 API](https://www.backblaze.com/docs/cloud-storage-call-the-s3-compatible-api) |
| 腾讯云 COS | 使用支持 S3 签名的接口，填写实际地域端点、区域及完整桶名 `<name>-<APPID>` | 桶域名。接入前按实际账号验证分段上传与删除。[COS 兼容配置](https://rclone.org/s3/#tencent-cos) |
| MinIO、Ceph RGW、Garage | 自建 S3 API 域名及配置的签名区域 | 可用路径风格。桶域名需要配置对应 DNS 和 TLS 证书。[MinIO](https://docs.min.io/aistor/developers/s3-api-compatibility/) · [Ceph](https://docs.ceph.com/en/latest/radosgw/s3/commons/) · [Garage](https://garagehq.deuxfleurs.fr/documentation/reference-manual/s3-compatibility/) |

连接测试将临时对象写入指定前缀，读回校验后用 S3 单对象删除请求清理。手动删除、保留期清理和失败上传清理也使用同一种删除请求。备份归档超过 8 MiB 时使用分段上传，因此备份凭据还需具备分段写入、完成和取消权限。开启对象版本控制时，历史版本的到期处理由桶生命周期配置负责。 [S3 存储实现](../../apps/server/src/backup/s3.rs)

### 从 S3 恢复到新主机

1. 保持旧网关和新主机业务入口隔离，准备同一数据库引擎的专用空库、已创建的独立可写工作目录，以及只读 S3 凭据。SQLite 的工作目录要求位于数据目录之外。授权只覆盖目标对象或前缀的读取。固定版本的 S3 对象可用 `--version-id` 指定。
2. 准备本地 JSON 配置，字段为 `endpoint`、`region`、`bucket`、`access_key_id`、`secret_access_key`，可选 `prefix` 和 `path_style`。把凭据文件权限限制给执行恢复的账号。SQLite 示例使用下面的命令。

   ```bash
   server restore-from-s3 --database sqlite --data-path ./data \
     --s3-config ./s3-readonly.json --object-key 'backup/归档对象.tar.gz' \
     --work-dir ./restore-work
   ```

3. MySQL 与 PostgreSQL 分别用 `--database mysql` 和 `--database postgres`，通过 `TUNNEL_DATABASE_URL` 指定隔离空库。已有独立记录的归档摘要和长度时，可附带 `--sha256`、`--size` 进行校验。程序核对下载长度、归档清单、SQL 摘要和数据库结构，导入后初始化空备份索引与对象存储配置。源归档继续保存在 S3。
4. 记录输出的 `recovery_id`。此时阶段为 `sealed`，当前数据库禁止启动网关。用相同的数据库连接参数执行受控恢复，SQLite 示例须沿用 `--data-path ./data`。完成 `enter --confirm-isolation`、托管材料核验、凭据复位、设备核验和 `finish` 后，在新网关配置备份目标与凭据。 [受控恢复](#受控恢复)

## 受控恢复

受控恢复用于在隔离环境校验恢复点、废止旧凭据，并按核验结果重新签发设备登记密钥。停用旧网关和相关入口，停止对同一数据库的应用写入。用原数据库引擎恢复数据库，托管在线 PKI、密钥和运行设置来自同一份数据库。使用外部材料的部署同时准备对应恢复点的外部文件。 [数据库维护命令](../../apps/server/src/database_maintenance.rs)

1. 用 `server inspect-database --database sqlite --data-path ./restore` 核对隔离副本。以下 SQLite 命令均以 `server secure-recovery --database sqlite --data-path ./restore` 开头。外部库改用对应的 `--database` 值，通过 `TUNNEL_DATABASE_URL` 连接隔离实例。
2. 用 `status` 查看恢复状态。确认旧网关和入口已隔离后，用 `enter --confirm-isolation` 打开恢复环节并记录返回的 `recovery_id`。托管部署执行 `verify --recovery-id <编号>` 核对数据库及材料绑定。
3. 用 `devices --recovery-id <编号>` 列出待核验设备。执行 `reset --recovery-id <编号> --admin-password-file <文件>` 废止旧凭据与授权，清除双因素认证绑定，并暂停现有映射及通知渠道。对已完成核验、归属账号有权接入的设备，用 `issue-device-key --recovery-id <编号> --device <设备编号> --output <新文件>` 签发登记密钥，并通过可信渠道交付。
4. 从 `enter` 记录的隔离时间起至少等待 30 秒，再运行 `finish --recovery-id <编号> --confirm-isolation`。在隔离网络中启动网关，按核验结果恢复成员与设备授权，重新领证，逐项验证映射和通知后开放入口。 [受控恢复实现](../../crates/tunnel-storage/src/database/maintenance/recovery.rs) · [CLI 参数](../../apps/server/src/database_maintenance/recovery.rs)

受控恢复的 `reset` 同时停用 FRP 和中微子入口，清除旧 FRP 共享 Token、OIDC 策略和中微子 License Key。入口 TLS 配置和中微子业务映射保留供复核。恢复服务前，为核验过的客户端签发新密钥，检查对应映射与证书，再按需启用兼容入口。

客户端保留自身的数据目录、登记密钥、信任材料与连接配置。受控恢复重新签发登记密钥时，按核验后的客户端配置重新领证。 [客户端初始化](setup.md#添加并启动客户端)
