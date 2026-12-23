# h3 0.0.9

源码来自 [crates.io 发布包](https://crates.io/crates/h3/0.0.9)，对应上游 tag `h3-v0.0.9` 与提交 `2ac5e29e601c49d5d7fbd925cb22e3369cc96aa3`。原始归档 SHA-256 为 `1f4e2c6a913fc1792a3f22d0e4b6f48378956aec17a6dc5a59b52c2e7138944e`，保留原 MIT 许可证。

本次同步以稳定发布归档为准，没有追踪已进入 WebTransport 版本演进的 master。上游 0.0.9 已包含 Tunnel 之前加入的未完成帧处理、无效帧状态和 256 KiB 帧缓存上限修复。源码同时采用上游对生命周期、未使用变量和未使用字段的清理，因此 third_party/h3 的既有编译 warning 已消除。

由于 `h3-quinn 0.0.10` 仍固定依赖 h3 0.0.8，Tunnel 的两个 HTTP/3 使用方同步升级到兼容 h3 0.0.9 的 `h3-quinn 0.0.12`，避免同一依赖图中出现两套 h3 trait。
