# Tunnel 备份和转发监控

1. 在网关启用 `--metrics 127.0.0.1:9660 --metrics-token-file <文件>`。让同机 Prometheus 通过 `credentials_file` 读取对应口令。
2. 把 `blackbox.yml` 加载到独立访问网络中的 Blackbox Exporter，替换 `prometheus.yml` 里的探针地址及业务映射域名和端口。HTTP 示例需要业务端点以 `200` 返回 `tunnel-monitor`。TCP 示例需要业务端逐行原样回显。通过映射访问这两个端点，确保探针经过真实转发链路。
3. 把 `prometheus.yml` 的抓取配置合入现有 Prometheus，同时加载 `alerts.yml`。配好 Alertmanager 后验证通知。示例使用默认每日备份，最长备份间隔和耗时阈值可按实际目标调整。
4. 查看 `up` 和 `probe_success`。前者表示抓取能否完成，后者表示业务回包是否符合预期。验证时先确认回包正常，然后在隔离环境停止业务回显，观察探针失败和恢复。

远程直接抓取指标时，为指标入口配置 ML-DSA-87 证书链和私钥。在采集端配置信任根，并使用启用了纯 `MLKEM1024` 和 `TLS_AES_256_GCM_SHA384` 的 TLS 1.3 客户端。Go 1.27 的默认 TLS 配置未启用纯 `MLKEM1024`。使用默认 Prometheus 配置时，按上面的方式在网关同机通过回环 HTTP 抓取。 [指标 TLS 配置](../../docs/zh-cn/reference.md#服务端配置)

`xigexb_tunnel_backup_last_success_timestamp_seconds` 使用最近一份成功归档的快照开始时间，目录内无成功归档时为 0。`xigexb_tunnel_backup_last_attempt_duration_seconds` 在本次进程测到任务耗时时提供数据。`xigexb_tunnel_backup_last_attempt_failed` 和 `xigexb_tunnel_backup_running` 分别反映最近完成的任务失败与当前任务运行状态。备份索引读取失败时，`xigexb_tunnel_backup_catalog_available` 为 0。
