# h3 0.0.8

源码来自 [crates.io 发布包](https://crates.io/crates/h3/0.0.8)，对应 upstream 提交 `22c1aa3f44d1463cd7644c8f654fffc9a6da305c`。原始归档 SHA-256 为 `10872b55cfb02a821b69dc7cf8dc6a71d6af25eb9a79662bec4a9d016056b3be`，保留原 MIT 许可证。

本地修订将未完成 HTTP/3 数据帧的流结束和无效帧状态交给协议错误处理。正常尾部字段和 WebTransport 流结束语义继续使用上游实现。合入等效修复的稳定版本可替换此目录。
