# 运行与恢复

[文档首页](README.md) · [English](../en/operations.md)

## 启动与验收

1. 服务端沿用原有启动配置与数据库，从数据库加载托管签发材料、通信口令和其他运行状态。客户端保留本地身份、登记密钥或 Broker 凭据。 [部署目录](../../deploy/README.md#数据和日志目录)
2. 从该节点的可信 HTTPS 管理入口打开管理台，检查「系统 → 系统设置 → 系统信息」，并读取 `GET /api/v1/openapi.json`。管理端 API 用于确认入口可用，设备控制连接与业务转发需分别验证。 [管理 API](management-api.md)
3. 在客户端主机运行 `client --config ./client.yml status`，查看本地进程和已确认的控制连接。再到「客户端 → 列表」核对在线状态。查看映射的已应用版本和监听状态，最后借助真实业务请求验证数据路径。 [客户端命令](reference.md#常用命令) · [排查示例](faq.md)
4. 已启用独立指标监听的部署可通过 `GET /healthz` 检查指标监听是否可用，通过 `GET /readyz` 检查数据库是否就绪。Prometheus 的 `GET /metrics` 使用指标专用 Bearer 口令。 [指标配置](reference.md#服务端配置)

## 证书轮换

网关和客户端证书默认每 6 小时轮换。在「资源 → 证书轮换」查看客户端、网关与密钥的当前状态。轮换 Tunnel CA 前在离线环境用 `server issue-pki-successor` 签发后继 CA，将所得目录配置为 `TUNNEL_PKI_SUCCESSOR_DIR`，再在「网关与密钥」中启用。 [配置与命令参考](reference.md)

配置 `root` 的直连客户端可经 HTTP/3 接收同根签发的新 Tunnel CA。用证书 ZIP 部署的直连客户端可用 `web_ca` 指向部署根证书，实现同样的信任更新。默认仅信任 Tunnel CA 的直连客户端和 MQTT 客户端通过可信渠道接收新 `tunnel-ca.pem`，并加载更新后的配置。更换部署根 CA 时，先向客户端分发经管理员核验的新信任材料，再按重叠信任、启用签发链、核对设备、退役旧信任的顺序推进。 [证书部署](setup.md#生成根-ca) · [轮换实现](../../crates/tunnel-management/src/gateway_rotation/)

## 备份与恢复

系统管理员在单网关部署中打开「系统 → 系统设置 → 备份」。这项功能要求网关独占数据库，并提供可写的独立备份目录。备份与恢复均会关闭本轮网关监听，控制台、设备与业务连接会暂时中断。中断时长取决于数据量和存储性能。 [维护锁与备份任务](../../apps/server/src/backup/job.rs)

1. 在「存储配置」选择本地或 S3 兼容对象存储。本地归档位于独立备份目录。Docker 中默认使用 `/app/backups`，可用 `TUNNEL_BACKUP_DIR` 指定。S3 配置包含端点、区域、桶和凭据，可按需设置前缀与路径风格寻址并测试连接。归档下载和恢复会核对大小及 SHA-256。保留 S3 历史归档时，确保记录对应的凭据仍能访问该对象。 [存储实现](../../apps/server/src/backup/service.rs) · [归档校验](../../apps/server/src/backup/archive.rs)
2. 在「定时备份」设置时间、时区与保留天数。默认启用，每天北京时间 00:00 执行，保留 7 天。若到点时同一天内已有任务，等网关空闲后补跑。启动或修改计划后从下一个有效时刻开始。点击「手动备份」提交，等待记录完成，再下载 `.tar.gz`。 [定时调度](../../apps/server/src/backup/schedule.rs)
3. 恢复时选择已完成的记录，先确认覆盖范围，再输入管理员的双因素动态码。未启用双因素认证的管理员输入当前密码。恢复要求归档使用同一数据库引擎和当前数据库结构。备份设置与业务数据回到归档时点，备份之后新增的业务记录会被清除，现有归档记录保留。网关重新上线后用恢复后的管理员凭据登录，检查最近一次恢复结果，核对客户端与业务映射。 [恢复流程](../../apps/server/src/backup/job.rs)

每份 `.tar.gz` 包含 SQLite、MySQL 或 PostgreSQL 专用数据库的完整 SQL 导出 `database.sql` 和完整性清单。托管证书、密钥和运行设置随数据库归档。`logs/` 是可清理的运行日志。备份索引保存在数据库，归档文件存放在独立备份目录或 S3。另行保管启动配置、显式引用的外部材料和离线根 CA。 [数据库工具和存储说明](reference.md#备份与恢复)

恢复会将账号、双因素认证配置、设备及授权回到备份点。备份之后使用或废止的恢复码可能重新生效。重新开放入口前，复核并重新执行备份之后发生的停用和撤权。安全事件后的恢复使用隔离环境和受控恢复流程。 [受控恢复](#受控恢复)

## 受控恢复

受控恢复用于在隔离环境校验恢复点、废止旧凭据，并按核验结果重新签发设备登记密钥。停用旧网关和相关入口，停止对同一数据库的应用写入。用原数据库引擎恢复数据库，托管在线 PKI、密钥和运行设置来自同一份数据库。使用外部材料的部署同时准备对应恢复点的外部文件。SQLite 停机快照可用 `server backup-sqlite --data-path ./data --output ./backup/state.db` 生成，输出须是支持硬链接的文件系统上的新路径。 [数据库维护命令](../../apps/server/src/database_maintenance.rs)

1. 用 `server inspect-database --database sqlite --data-path ./restore` 核对隔离副本。以下 SQLite 命令均以 `server secure-recovery --database sqlite --data-path ./restore` 开头。外部库改用对应的 `--database` 值，通过 `TUNNEL_DATABASE_URL` 连接隔离实例。
2. 用 `status` 查看恢复状态。确认旧网关和入口已隔离后，用 `enter --confirm-isolation` 打开恢复环节并记录返回的 `recovery_id`。托管部署执行 `verify --recovery-id <编号>` 核对数据库及材料绑定。
3. 用 `devices --recovery-id <编号>` 列出待核验设备。执行 `reset --recovery-id <编号> --admin-password-file <文件>` 废止旧凭据与授权，清除双因素认证绑定，并暂停现有映射及通知渠道。对已完成核验、归属账号有权接入的设备，用 `issue-device-key --recovery-id <编号> --device <设备编号> --output <新文件>` 签发登记密钥，并通过可信渠道交付。
4. 从 `enter` 记录的隔离时间起至少等待 30 秒，再运行 `finish --recovery-id <编号> --confirm-isolation`。在隔离网络中启动网关，按核验结果恢复成员与设备授权，重新领证，逐项验证映射和通知后开放入口。 [受控恢复实现](../../crates/tunnel-storage/src/database/maintenance/recovery.rs) · [CLI 参数](../../apps/server/src/database_maintenance/recovery.rs)

客户端保留自身的数据目录、登记密钥、信任材料与连接配置。受控恢复重新签发登记密钥时，按核验后的客户端配置重新领证。 [客户端初始化](setup.md#添加并启动客户端)
