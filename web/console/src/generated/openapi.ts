// 由服务端 OpenAPI 定义生成，请运行 pnpm generate:api 更新。

export type Account = {
  enabled: boolean;   must_change: boolean
  revision: Decimal;   role: AccountRole
  username: string
}

export type AccountRole = ("admin" | "user" | "")

export type Client = {
  access: ClientAccess;   apply_global_security_group: boolean
  capabilities: ((ClientCapabilities) | (null));   certificate: (string | null)
  client_type: ClientType;   control_heartbeat_secs: (number | null)
  default_relay_compression: (boolean | null);   default_relay_protocol: ((RelayProtocol) | (null))
  has_legacy_neutrino: boolean;   id: string
  label: string;   last_connected_at: (number | null)
  last_peer_generation: (number | null);   note: string
  online: boolean;   peer_generation: (number | null)
  profile: ((ClientProfile) | (null));   protocol_enabled: boolean
  relay_protocols: Array<RelayProtocol>;   resources?: ((DeviceResources) | (null))
  rotate: boolean
}

export type ClientAccess = (({
  type: ("direct")
}) | ({
  authentication: ("independent" | "shared");   profile_id: string
  type: ("mqtt")
}))

export type ClientAccessInput = (({
  type: ("direct")
}) | ({
  authentication: ("shared");   profile_id: string
  type: ("mqtt")
}) | ({
  authentication: ("independent");   credential_ref: string
  profile_id: string;   type: ("mqtt")
}))

export type ClientCapabilities = {
  config_snapshot: boolean;   p2p: boolean
  proxy_protocol: boolean;   udp_session: boolean
}

export type ClientKey = {
  client_key: string
}

export type ClientPage = {
  items: Array<Client>;   page: number
  page_size: number;   total: number
}

export type ClientProfile = {
  annotations: Record<string, string>;   feature_gates: Record<string, boolean>
  metadata: Record<string, string>
}

export type ClientType = ("native" | "frp" | "neutrino")

export type CompatFrpMaterials = {
  auth_oidc_json: (string | null);   auth_token: (string | null)
  revision: number;   tls_cert_pem: (string | null)
  tls_trusted_ca_pem: (string | null)
}

export type CompatFrpSettings = {
  allow_port_groups: Array<string>;   allow_ports: Array<string>
  auth_heartbeats: boolean;   auth_new_work_conns: boolean
  auth_oidc_json_configured: boolean;   auth_oidc_subject: (string | null)
  auth_token_configured: boolean;   control: string
  enabled: boolean;   heartbeat_timeout_secs: (number | null)
  http: (string | null);   https: (string | null)
  kcp: (string | null);   legacy_tcp_listener: boolean
  quic: (string | null);   revision: number
  running: boolean;   runtime_error: (string | null)
  runtime_revision: (number | null);   shared_tcp: string
  subdomain_host: (string | null);   tcp_mux: boolean
  tcpmux: (string | null);   tcpmux_passthrough: boolean
  tls_cert_pem_configured: boolean;   tls_force: boolean
  tls_key_pem_configured: boolean;   tls_trusted_ca_pem_configured: boolean
  wire_protocol: ("auto" | "v1" | "v2")
}

export type CompatFrpSettingsInput = {
  allow_port_groups: Array<string>;   allow_ports: Array<string>
  auth_heartbeats: boolean;   auth_new_work_conns: boolean
  auth_oidc_json?: (string | null);   auth_oidc_subject?: (string | null)
  auth_token?: (string | null);   control: string
  enabled: boolean;   heartbeat_timeout_secs?: (number | null)
  http?: (string | null);   https?: (string | null)
  kcp?: (string | null);   legacy_tcp_listener?: boolean
  quic?: (string | null);   revision: number
  subdomain_host?: (string | null);   tcp_mux: boolean
  tcpmux?: (string | null);   tcpmux_passthrough: boolean
  tls_cert_pem?: (string | null);   tls_force: boolean
  tls_key_pem?: (string | null);   tls_trusted_ca_pem?: (string | null)
  wire_protocol: ("auto" | "v1" | "v2")
}

export type CompatNeutrinoCredential = {
  client_id: string;   license_key: string
  provider_id: string
}

export type CompatNeutrinoMapping = {
  listen_port: number;   protocol: ("tcp" | "udp")
  provider_id: string;   target_host: string
  target_port: number;   udp_responses: number
  udp_timeout_ms: number
}

export type CompatNeutrinoMappingInput = {
  listen_port: number;   protocol: ("tcp" | "udp")
  provider_id: string;   target_host: string
  target_port: number;   udp_responses?: number
  udp_timeout_ms?: number
}

export type CompatNeutrinoMaterials = {
  credentials: ((Array<CompatNeutrinoCredential>) | (null));   revision: number
  tls_cert_pem: (string | null)
}

export type CompatNeutrinoSettings = {
  credentials_configured: boolean;   enabled: boolean
  legacy_tcp_listener: boolean;   mappings: Array<CompatNeutrinoMapping>
  plain_listen: string;   revision: number
  running: boolean;   runtime_error: (string | null)
  runtime_revision: (number | null);   shared_plain: boolean
  shared_tcp: string;   tls_cert_pem_configured: boolean
  tls_key_pem_configured: boolean;   tls_listen: (string | null)
}

export type CompatNeutrinoSettingsInput = {
  credentials?: ((Array<CompatNeutrinoCredential>) | (null));   enabled: boolean
  legacy_tcp_listener?: boolean;   mappings?: Array<CompatNeutrinoMappingInput>
  plain_listen: string;   revision: number
  shared_plain?: boolean;   tls_cert_pem?: (string | null)
  tls_key_pem?: (string | null);   tls_listen?: (string | null)
}

export type CompatNeutrinoTruststoreInput = {
  password: string;   revision?: (number | null)
}

export type CompatTlsCertificateInput = {
  revision: number;   subject_alt_names: Array<string>
}

export type ConnectionQuotaPolicy = {
  aggregate_ipv6_64: boolean;   max_connections: number
  max_sources: number;   revision: Decimal
}

export type ConsoleSnapshot = {
  clients: Array<Client>;   mappings: Array<Mapping>
  status: Status
}

export type CredentialChallenge = {
  id: string;   public_key: string
}

export type CredentialEnvelope = {
  challenge_id: string;   ciphertext: string
  nonce: string;   public_key: string
}

export type DdnsAddressFamily = ("ipv4" | "ipv6")

export type DdnsMode = ("server_managed")

export type DdnsObservation = {
  client_id: string;   config_revision: number
  observed: Record<string, unknown>;   observed_at: number
  probe_id: string;   sequence: number
  task_id: string
}

export type DdnsRecordType = ("A" | "AAAA" | "TXT" | "CNAME" | "MX" | "SRV" | "CAA" | "NS" | "PTR")

export type DdnsTask = {
  client_id: string;   confirm_samples: number
  credential_id: (string | null);   enabled: boolean
  id: string;   interval_secs: number
  min_change_interval_secs: number;   mode: DdnsMode
  name: string;   owner: string
  probe_urls: Array<string>;   provider: string
  record_kind: DdnsRecordType;   record_name: string
  record_type: DdnsAddressFamily;   remark: string
  revision: Decimal;   ttl: number
  zone: string
}

export type DdnsTaskInput = {
  client_id: string;   confirm_samples?: number
  credential_id?: string;   enabled?: boolean
  interval_secs?: number;   min_change_interval_secs?: number
  mode?: DdnsMode;   name: string
  probe_urls?: Array<string>;   provider: string
  record_kind: DdnsRecordType;   record_name: string
  record_type: DdnsAddressFamily;   remark?: string
  ttl?: number;   zone: string
}

export type Decimal = string

export type DeviceResources = {
  cpu_cores: (number | null);   cpu_percent: (number | null)
  cpu_scope: ("host" | "cgroup" | "unknown");   deployment: ("native" | "container" | "unknown")
  disk_total_bytes: (number | null);   disk_used_bytes: (number | null)
  memory_scope: ("host" | "cgroup" | "unknown");   memory_total_bytes: (number | null)
  memory_used_bytes: (number | null);   received_at_ms: number
}

export type Error = {
  code?: string;   error: string
  field_errors?: Record<string, string>;   trace_id?: string
}

export type HttpHeaderRule = {
  name: string;   source: ("fixed" | "request_header" | "source_ip" | "source_port")
  value?: string
}

export type Mapping = ((MappingInput) & (MappingConfigVersion) & (MappingRelay) & ({
  apply_client_security_group: boolean;   apply_global_security_group: boolean
  drain_until?: (number | null);   effective_relay_compression: (boolean | null)
  effective_relay_protocol: ((RelayProtocol) | (null));   listening?: boolean
  note: string;   relay_protocol_source: ("mapping" | "provider")
}))

export type MappingConfigVersion = {
  applied_revision: Decimal;   config_error: (string | null)
  config_state: ("pending" | "committed" | "applied" | "failed");   desired_mapping?: ((MappingInput) | (null))
  desired_revision: Decimal;   operation_id: (string | null)
}

export type MappingInput = {
  apply_client_security_group?: boolean;   apply_global_security_group?: boolean
  business_protocols?: Array<("http" | "http2" | "websocket" | "tls" | "https" | "mqtts" | "dot" | "mqtt" | "redis" | "postgresql" | "mongodb" | "mssql" | "amqp" | "kafka" | "memcached" | "zookeeper" | "cassandra" | "stomp" | "ssh" | "rdp" | "smb" | "socks4" | "socks5" | "modbus_tcp" | "s7" | "iec104" | "opcua" | "dnp3" | "bgp" | "ldap" | "rtmp" | "dns" | "sip" | "stun" | "turn" | "rtsp" | "syslog" | "xmpp" | "webdav" | "ipp" | "http_connect" | "doh" | "grpc_web" | "soap" | "upnp" | "git" | "irc" | "rsync" | "ajp" | "fastcgi" | "clickhouse" | "oracle_tns" | "bolt" | "dubbo" | "thrift" | "hazelcast" | "pulsar" | "rocketmq" | "java_rmi" | "jdwp" | "drda" | "nsq" | "bittorrent" | "bitcoin" | "monero" | "openvpn_tcp" | "pptp" | "iscsi" | "nfs" | "adb" | "ethernet_ip" | "fins_tcp" | "mc_protocol" | "smpp" | "quic" | "http3" | "ntp" | "snmp" | "dhcp" | "tftp" | "coap" | "ssdp" | "wireguard" | "dtls" | "ikev2" | "radius" | "rtp" | "rtcp" | "bacnet" | "ipfix" | "netflow" | "mdns" | "llmnr" | "openvpn_udp" | "l2tp" | "vxlan" | "geneve" | "gtpu" | "gtpc" | "pfcp" | "dhcpv6" | "nbns" | "nat_pmp" | "pcp" | "sflow" | "rip" | "bfd" | "hsrp" | "ptp" | "mqtt_sn" | "knx_ip" | "fins_udp" | "artnet" | "sacn" | "osc" | "srt" | "udt" | "rtp_midi" | "bittorrent_dht" | "utp" | "source_query" | "bedrock" | "doq" | "smb_quic" | "mqtt_quic" | "libp2p_quic" | "moq" | "rtp_quic")>;   enabled: boolean
  first_data_timeout_secs?: number;   kind: ("tcp" | "udp" | "stcp" | "sudp" | "xtcp")
  label: string;   note?: string
  path: string;   port?: number
  provider: MappingProvider;   proxy_protocol?: ("v1" | "v2" | null)
  relay_compression?: (boolean | null);   relay_protocol?: ((RelayProtocol) | (null))
  server_speaks_first?: boolean;   target: string
  target_adapter?: TargetAdapter;   target_idle_ms?: number
  target_protocol?: TargetProtocol;   udp_policy?: {
    responses: number;     timeout_ms: number
  }
}

export type MappingProvider = ((string) | ("server")) & string

export type MappingRelay = {
  effective_relay_compression?: (boolean | null);   effective_relay_protocol?: ((RelayProtocol) | (null))
  relay_compression?: (boolean | null);   relay_protocol?: ((RelayProtocol) | (null))
  relay_protocol_source?: ("mapping" | "provider");   target_adapter?: TargetAdapter
  target_idle_ms?: number;   target_protocol?: TargetProtocol
}

export type MqttProfileSummary = {
  allow_shared: boolean;   id: string
  label: string;   security: ("plain" | "tls" | "pqc")
}

export type NativeIngressStatus = {
  address: string;   max_ports_per_provider: number
  ports: Array<[number, number]>
}

export type RelayProtocol = ("tcp" | "kcp" | "quic" | "websocket" | "wss" | "mqtt")

export type RouteMetrics = {
  active: number;   datagrams_down: Decimal
  datagrams_up: Decimal;   download: Decimal
  established: Decimal;   failed: Decimal
  upload: Decimal
}

export type Status = {
  datagrams_down: Decimal;   datagrams_up: Decimal
  download: Decimal;   native: ((NativeIngressStatus) | (null))
  online: number;   route_metrics: Record<string, RouteMetrics>
  udp_active: number;   upload: Decimal
  work_latency: ((WorkLatency) | (null))
  endpoint?: {
    total: number; online: number; offline: number; disabled: number
    upload: Decimal; download: Decimal; traffic_available: boolean
  }
}

export type TargetAdapter = {
  encoding: TargetEncoding;   key?: string
  method: ("GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS");   path: string
  request_headers?: Array<HttpHeaderRule>
}

export type TargetEncoding = ("raw" | "query" | "json" | "form" | "multipart")

export type TargetProtocol = ("tcp" | "udp" | "http" | "https" | "ws" | "wss")

export type VisitorMappingInput = {
  device: string;   gateway_endpoint?: string
  listen: string;   mapping: MappingInput
}

export type WafPolicy = {
  enabled: boolean;   limits?: {
    max_body_bytes: number;     max_header_bytes: number
    request_timeout_ms: number
  }
  management_enabled?: boolean;   mode?: ("Detect" | "Block")
  seclang?: string
}

export type WebTerminalSessionInput = {
  ticket: WebTerminalTicket
}

export type WebTerminalTicket = {
  expires_at: number;   id: string
  mac: string;   mapping: string
  nonce: string;   origin: string
  subject: string
}

export type WebTerminalTicketInput = {
  mapping: string;   origin: string
}

export type WebTerminalTicketResponse = {
  expires_at: number;   frame_bytes: number
  sftp: false;   ticket: WebTerminalTicket
}

export type WorkLatency = {
  age_ms: number;   milliseconds: number
}
