# Overview

[Documentation](README.md) · [简体中文](../zh-cn/overview.md)

xigexb-tunnel connects private applications to a reachable gateway. You can access SSH through a public port, publish an internal web application by domain, or connect authorized devices privately.

The server and client can run as native binaries or with Docker Compose. The web console manages devices, mappings, access, and alerts. The server defaults to SQLite and also supports PostgreSQL and MySQL.

Internal CAs and device certificates use ML-DSA-87. Device TLS 1.3 and QUIC connections use `MLKEM1024` key exchange and the `TLS_AES_256_GCM_SHA384` cipher suite. Business domains can use [automatically issued site certificates](examples.md#deploy-business-certificates). Frontend Nginx serves public HTTPS for the console, Tunnel uses HTTP on `9650/TCP`, and `9650/UDP` serves native client enrollment over PQC HTTP/3. Clients can reach the gateway directly or use a compatible MQTT broker for control and work streams. [Ports and configuration](reference.md) · [Setup](setup.md) · [Examples](examples.md)
