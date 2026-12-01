# xigexb-tunnel 文档

文档随仓库提交演进。使用已安装的发行版时，切换到对应版本的仓库引用，再按该版本的命令和配置操作。

| 入口 | 适用场景 |
| --- | --- |
| [部署指南](../deploy/README.md) | 用 GitHub Release 程序或 Docker Hub 镜像启动服务端、登录管理台并接入客户端 |
| [从源码快速开始](quickstart.md) | 在开发机上构建程序并运行本机管理台 |
| [运行指南](12-running.md) | 注册设备，配置映射，使用容器、告警、证书轮换和日志 |
| [运行参考](runtime-reference.md) | 查找服务端与客户端命令、默认监听、认证方式和源码入口 |
| [虚拟网络](virtual-network.md) | 将两台客户端的 TUN 接口通过已授权的 STCP 映射连接 |
| [原生协议 v1](11-protocol-v1.md) | 查阅当前设备通信消息、角色、帧和能力标记 |
| [功能状态矩阵](03-feature-parity.md) | 按功能编号查询设计、实现、复验状态与代码位置 |
| [验收记录](verification.md) | 查询已记录的场景、环境、证据来源和覆盖边界 |

## 设计与演进

这些文档记录产品目标、规则和验收要求。各目标的实际交付状态见功能矩阵。

- [总体架构与实施阶段](01-architecture.md)
- [端口、业务与传输设计](06-ports-and-transports.md)
- [告警与通知设计](07-notifications.md)
- [证书与通信安全设计](08-certificates-and-security.md)
- [自动与手动轮换设计](10-rotation-management.md)
- [最小部署、逐级升级与发布门槛](13-deployment-and-operations.md)

## 参与维护

行为发生变化时，更新对应运行步骤、参考项和功能状态。记录复验时附上源代码版本、平台、数据库、场景和结果。贡献与安全报告入口见项目说明。 [贡献指南](../CONTRIBUTING.md) · [安全问题报告](../SECURITY.md)

文档结构参考 Kubernetes 的任务与参考入口、Prometheus 的配置和操作手册，以及 Cargo 的命令与配置参考。 [Kubernetes Documentation](https://kubernetes.io/docs/home/) · [Prometheus Documentation](https://prometheus.io/docs/introduction/overview/) · [Cargo Reference](https://docs.rust-lang.org/cargo/reference/index.html)
