# 概述

[文档首页](README.md) · [English](../en/overview.md)

xigexb-tunnel 将内网应用接入可达的网关。你可以通过公网端口访问 SSH，通过域名访问内网 Web 应用，也可以在授权设备之间建立私有连接。

服务端和客户端支持原生运行与 Docker Compose 部署。Web 管理台负责设备、映射、权限与告警。服务端默认使用 SQLite，也支持 PostgreSQL 和 MySQL。

内部 CA 和设备证书使用 ML-DSA-87，设备 TLS 1.3 与 QUIC 使用 `MLKEM1024` 密钥交换和 `TLS_AES_256_GCM_SHA384` 套件。业务域名可使用[自动签发的站点证书](examples.md#部署业务证书)。前置 Nginx 为管理台提供公网 HTTPS，Tunnel 的 `9650/TCP` 使用 HTTP，`9650/UDP` 专用于原生客户端 PQC HTTP/3 领证。客户端可以直接接入网关，也可以用符合要求的 MQTT Broker 承载控制和工作流。 [端口与配置](reference.md) · [部署](setup.md) · [使用示例](examples.md)
