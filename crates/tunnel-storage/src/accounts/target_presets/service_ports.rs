//! 新建个人空间时保存的目标端口目录，同号服务共用一条可搜索的预设。

use super::{MAX_PRESET_ENTRIES, TargetPortPreset};

const PORTS: &[(&str, u16)] = &[
    // Web、远程访问与基础服务
    ("HTTP（Nginx / Apache HTTP Server / Caddy）", 80),
    ("HTTPS（Nginx / Apache HTTP Server / Caddy）", 443),
    ("FTP（vsftpd）", 21),
    ("SSH / SFTP（OpenSSH）", 22),
    ("DNS（BIND / CoreDNS）", 53),
    ("DHCP 服务端（Kea）", 67),
    ("TFTP（tftpd-hpa）", 69),
    ("NTP（chrony）", 123),
    ("SNMP（Net-SNMP）", 161),
    ("LDAP（OpenLDAP）", 389),
    ("SMB（Samba）", 445),
    ("rsync 服务", 873),
    ("NFS", 2049),
    ("Tomcat / Jenkins / Keycloak HTTP（开发模式）", 8080),
    ("管理接口（Kubernetes API / K3s）", 6443),
    ("远程桌面（xrdp）", 3389),
    // 数据库、检索与对象存储
    ("MySQL / MariaDB", 3306),
    ("TiDB SQL", 4000),
    ("PostgreSQL", 5432),
    ("Redis / Valkey", 6379),
    ("Redis / Valkey Sentinel", 26379),
    ("Memcached", 11211),
    ("MongoDB", 27017),
    ("Apache Cassandra CQL", 9042),
    ("Apache CouchDB", 5984),
    ("ClickHouse HTTP / Home Assistant", 8123),
    ("MinIO API / ClickHouse 原生 TCP / SonarQube Web", 9000),
    ("MinIO Console（常用固定端口）", 9001),
    ("Elasticsearch / OpenSearch HTTP", 9200),
    ("Elasticsearch / OpenSearch 节点传输", 9300),
    ("Kibana / OpenSearch Dashboards", 5601),
    ("Apache Solr", 8983),
    ("Qdrant HTTP", 6333),
    ("Qdrant gRPC", 6334),
    ("Milvus gRPC", 19530),
    ("Meilisearch HTTP", 7700),
    ("Typesense HTTP", 8108),
    ("Apache Druid Broker", 8082),
    ("etcd 客户端", 2379),
    ("etcd 节点通信", 2380),
    ("OpenBao API", 8200),
    ("InfluxDB 1.x / 2.x HTTP", 8086),
    ("InfluxDB 3 HTTP", 8181),
    // 消息、物联网与工业协议
    ("MQTT（Mosquitto / EMQX）", 1883),
    ("MQTT TLS（Mosquitto / EMQX 需配置）", 8883),
    ("EMQX Dashboard", 18083),
    ("RabbitMQ AMQP", 5672),
    ("RabbitMQ 管理界面（需启用插件）", 15672),
    ("Apache Kafka Broker", 9092),
    ("Apache Pulsar Broker", 6650),
    ("NATS 客户端", 4222),
    ("NATS 监控（需启用）", 8222),
    ("NSQ nsqd TCP", 4150),
    ("Modbus TCP", 502),
    ("OPC UA TCP", 4840),
    ("BACnet/IP", 47808),
    // 监控、日志、追踪与交付
    ("Grafana / Gitea / Forgejo / Uptime Kuma", 3000),
    ("Prometheus", 9090),
    ("Prometheus Alertmanager", 9093),
    ("Prometheus Node Exporter", 9100),
    ("Prometheus Blackbox Exporter", 9115),
    ("Grafana Loki HTTP", 3100),
    ("Grafana Tempo HTTP", 3200),
    ("Jaeger 查询界面", 16686),
    ("OpenTelemetry OTLP gRPC", 4317),
    ("OpenTelemetry OTLP HTTP", 4318),
    ("Zabbix Agent", 10050),
    ("Zabbix Server / Proxy", 10051),
    ("Docker Registry", 5000),
    ("Nexus Repository", 8081),
    ("Portainer HTTPS", 9443),
    // 文件、开发与家庭服务
    ("Syncthing 管理界面", 8384),
    ("Syncthing 同步", 22000),
    ("Syncthing 本地发现", 21027),
    ("Jellyfin HTTP", 8096),
    ("CUPS IPP", 631),
    ("S3 网关（SeaweedFS）", 8333),
    ("Vite 开发服务", 5173),
    ("Django / Uvicorn 开发服务", 8000),
];

const _: () = assert!(PORTS.len() <= MAX_PRESET_ENTRIES);

pub(super) fn new_workspace_ports() -> Vec<TargetPortPreset> {
    PORTS
        .iter()
        .map(|&(label, port)| TargetPortPreset {
            label: label.to_owned(),
            port,
        })
        .collect()
}
