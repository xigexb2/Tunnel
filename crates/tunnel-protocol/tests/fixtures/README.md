# V1 协议字节样本

`v1.hex` 的每行是样本名和小写十六进制字节。以已部署的 `ccda16c408f64a2bdcd6dd0db4859d2ec9fe82a3` 源码为基准，按其中的 MessagePack 字段、帧布局、CRC32、探测和租约签名格式独立编码。租约签名输入样本 `xtcp_signing_bytes` 采用当前 ML-DSA-87 域分隔。样本使用固定测试 UUID 和测试口令。

握手和业务信令样本包含协议帧头、完整载荷、CRC32 和帧尾。业务数据帧、XTCP 探测和租约签名输入各自使用对应层的字节格式。

```sh
cargo test --locked -p tunnel-protocol --test v1_wire
```

兼容性回归使用这些固定字节。新增能力时可补充样本，并继续校验已有 V1 样本。
