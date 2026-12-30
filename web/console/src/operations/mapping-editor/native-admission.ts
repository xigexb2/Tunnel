/**
 * 管理原生映射的业务协议选项、首包限制与配置回显
 *
 * 创建时间：2026-12-30T12:06:37+08:00
 * 版本：0.0.9
 * 作者：xigexb
 */
import type { MappingInput } from '../../api'
import { formatDuration } from '../../display/quantities'

export type BusinessProtocols = NonNullable<MappingInput['business_protocols']>
type BusinessProtocol = BusinessProtocols[number]
export type Ingress = 'tcp' | 'udp'

/** 与服务端缺省值保持一致，单位为秒 */
export const defaultFirstDataTimeout = 10

type Admission = Pick<MappingInput, 'kind' | 'business_protocols' | 'first_data_timeout_secs' | 'server_speaks_first'>

/** 业务协议按集合匹配，仅排序副本，不改变控件顺序或清除重复输入 */
export function comparableProtocols(protocols?: BusinessProtocols): BusinessProtocols {
  return [...(protocols ?? [])].sort()
}

/** 比较生效配置时补齐接口默认值，忽略 UDP 入口暂存的 TCP 草稿 */
export function comparableAdmission(mapping: Admission) {
  const tcp = mapping.kind === 'tcp'
  return {
    business_protocols: comparableProtocols(mapping.business_protocols),
    first_data_timeout_secs: tcp ? mapping.first_data_timeout_secs ?? defaultFirstDataTimeout : defaultFirstDataTimeout,
    server_speaks_first: tcp && Boolean(mapping.server_speaks_first),
  }
}

/** 显示名、接口值与常用别名都可用于检索 */
function option(value: BusinessProtocol, label: string, aliases = '') {
  return { value, label, search: `${label} ${value} ${aliases}`.trim() }
}

/** 匹配分类名时显示整组协议 */
function group(label: string, ...options: ReturnType<typeof option>[]) {
  return { label, key: label, search: label, options }
}

/** 每个入口独立列出可选协议，避免把共享协议误判为跨协议转发 */
export const businessGroups = {
  tcp: [
    group('Web 与加密连接',
      option('http', 'HTTP', '明文 HTTP/1 HTTP/2 h2c'), option('http2', 'HTTP/2', '明文 h2c'),
      option('websocket', 'WebSocket', '明文 WS'), option('tls', 'TLS', 'ClientHello'),
      option('https', 'HTTPS', 'TLS ALPN h2 http/1.1'), option('mqtts', 'MQTTS', 'MQTT over TLS ALPN'),
      option('dot', 'DoT', 'DNS over TLS ALPN')),
    group('明文 HTTP/1 应用',
      option('webdav', 'WebDAV'), option('ipp', 'IPP', '互联网打印'), option('http_connect', 'HTTP CONNECT', '代理'),
      option('doh', 'DoH（TLS 卸载后）', 'DNS over HTTPS'), option('grpc_web', 'gRPC-Web', 'grpc web'),
      option('soap', 'SOAP'), option('upnp', 'UPnP')),
    group('数据库与缓存',
      option('redis', 'Redis', 'RESP'), option('postgresql', 'PostgreSQL', 'pgsql postgres'),
      option('mongodb', 'MongoDB'), option('mssql', 'MS SQL Server', 'TDS SQLServer'),
      option('memcached', 'Memcached'), option('cassandra', 'Cassandra'),
      option('clickhouse', 'ClickHouse'), option('oracle_tns', 'Oracle TNS'), option('bolt', 'Bolt', 'Neo4j'),
      option('hazelcast', 'Hazelcast'), option('drda', 'DRDA', 'DB2')),
    group('消息与协调服务',
      option('mqtt', 'MQTT', '明文'), option('amqp', 'AMQP'), option('kafka', 'Kafka'),
      option('zookeeper', 'ZooKeeper'), option('stomp', 'STOMP'), option('xmpp', 'XMPP'),
      option('pulsar', 'Pulsar'), option('rocketmq', 'RocketMQ'), option('nsq', 'NSQ')),
    group('开发工具、中间件与 RPC',
      option('git', 'Git'), option('ajp', 'AJP', 'Tomcat'), option('fastcgi', 'FastCGI', 'FCGI'),
      option('dubbo', 'Dubbo'), option('thrift', 'Thrift'), option('java_rmi', 'Java RMI'),
      option('jdwp', 'JDWP', 'Java 调试'), option('adb', 'ADB', 'Android 调试')),
    group('远程访问与代理',
      option('ssh', 'SSH'), option('rdp', 'RDP', '远程桌面'), option('socks4', 'SOCKS4'), option('socks5', 'SOCKS5'),
      option('openvpn_tcp', 'OpenVPN TCP'), option('pptp', 'PPTP', 'VPN')),
    group('存储与文件共享',
      option('smb', 'SMB'), option('rsync', 'rsync'), option('iscsi', 'iSCSI'), option('nfs', 'NFS')),
    group('点对点网络',
      option('bittorrent', 'BitTorrent', 'BT P2P'), option('bitcoin', 'Bitcoin', 'BTC 比特币'),
      option('monero', 'Monero', 'XMR 门罗币')),
    group('工业控制',
      option('modbus_tcp', 'Modbus TCP'), option('s7', 'S7', '西门子 Siemens'),
      option('iec104', 'IEC 104', 'IEC 60870-5-104'), option('opcua', 'OPC UA'), option('dnp3', 'DNP3'),
      option('ethernet_ip', 'EtherNet/IP', 'CIP'), option('fins_tcp', 'FINS TCP', '欧姆龙 Omron'),
      option('mc_protocol', 'MC Protocol', '三菱 Mitsubishi')),
    group('网络与目录服务',
      option('bgp', 'BGP'), option('ldap', 'LDAP'), option('dns', 'DNS', '域名解析'), option('syslog', 'Syslog', '日志')),
    group('音视频与通信',
      option('rtmp', 'RTMP'), option('rtsp', 'RTSP'), option('sip', 'SIP'), option('stun', 'STUN'), option('turn', 'TURN'),
      option('irc', 'IRC'), option('smpp', 'SMPP', '短信')),
  ],
  udp: [
    group('QUIC 与应用协议',
      option('quic', 'QUIC', '通用'), option('http3', 'HTTP/3', 'QUIC ALPN h3'),
      option('doq', 'DoQ', 'DNS over QUIC ALPN'), option('smb_quic', 'SMB over QUIC', 'ALPN'),
      option('mqtt_quic', 'MQTT over QUIC', 'ALPN'), option('libp2p_quic', 'libp2p over QUIC', 'ALPN'),
      option('moq', 'MoQ', 'Media over QUIC ALPN'), option('rtp_quic', 'RTP over QUIC', 'ALPN RoQ')),
    group('安全与认证',
      option('wireguard', 'WireGuard', 'VPN'), option('dtls', 'DTLS'),
      option('ikev2', 'IKEv2', 'IPsec VPN'), option('radius', 'RADIUS'),
      option('openvpn_udp', 'OpenVPN UDP'), option('l2tp', 'L2TP', 'VPN')),
    group('隧道与移动网络',
      option('vxlan', 'VXLAN'), option('geneve', 'Geneve'), option('gtpu', 'GTP-U'),
      option('gtpc', 'GTP-C'), option('pfcp', 'PFCP')),
    group('网络服务与发现',
      option('dns', 'DNS', '域名解析'), option('mdns', 'mDNS'), option('llmnr', 'LLMNR'),
      option('ntp', 'NTP', '时间同步'), option('dhcp', 'DHCP'), option('tftp', 'TFTP'), option('ssdp', 'SSDP'),
      option('dhcpv6', 'DHCPv6'), option('nbns', 'NBNS', 'NetBIOS'),
      option('nat_pmp', 'NAT-PMP'), option('pcp', 'PCP'), option('ptp', 'PTP', '时间同步')),
    group('运维与监控',
      option('snmp', 'SNMP'), option('syslog', 'Syslog', '日志'), option('ipfix', 'IPFIX'), option('netflow', 'NetFlow'),
      option('sflow', 'sFlow'), option('rip', 'RIP', '路由'), option('bfd', 'BFD'), option('hsrp', 'HSRP')),
    group('音视频与通信',
      option('rtp', 'RTP'), option('rtcp', 'RTCP'), option('sip', 'SIP'), option('stun', 'STUN'), option('turn', 'TURN'),
      option('srt', 'SRT'), option('udt', 'UDT'), option('rtp_midi', 'RTP-MIDI')),
    group('物联网与楼宇控制',
      option('coap', 'CoAP'), option('bacnet', 'BACnet', 'BACnet/IP'), option('mqtt_sn', 'MQTT-SN'),
      option('knx_ip', 'KNXnet/IP', 'KNX IP'), option('fins_udp', 'FINS UDP', '欧姆龙 Omron')),
    group('舞台控制与灯光',
      option('artnet', 'Art-Net'), option('sacn', 'sACN', 'E1.31'), option('osc', 'OSC', 'Open Sound Control')),
    group('点对点网络与游戏',
      option('bittorrent_dht', 'BitTorrent DHT', 'BT P2P'), option('utp', 'µTP', 'uTP BitTorrent'),
      option('source_query', 'Source Query', 'Valve A2S'), option('bedrock', 'Bedrock', 'Minecraft 基岩版')),
  ],
}

/** 编辑、列表检索和回显共用一次构建的分类索引 */
function indexOptions(ingress: Ingress) {
  const index = new Map<BusinessProtocol, { label: string; search: string }>()
  for (const { label, options } of businessGroups[ingress]) {
    for (const item of options) index.set(item.value, { label: item.label, search: `${label} ${item.search}` })
  }
  return index
}

/** 按入口校验可选项并查询对应的展示信息 */
export const businessOptions = { tcp: indexOptions('tcp'), udp: indexOptions('udp') }

/** 仅支持同协议转发，UDP 还需要连续复用同一个来源会话 */
export function protocolRestriction(crossProtocol: boolean, perRequest: boolean): string {
  if (crossProtocol) return '筛选业务协议需要入口协议与目标协议一致'
  if (perRequest) return '筛选业务协议需要按来源复用 UDP 会话'
  return ''
}

/** 列表、详情与历史版本共用协议显示名称 */
export function businessProtocolText(mapping: MappingInput, limit?: number): string {
  const protocols = mapping.business_protocols
  if (!protocols?.length) return '不筛选'
  const options = mapping.kind === 'udp' ? businessOptions.udp : businessOptions.tcp
  const visible = limit ? protocols.slice(0, limit) : protocols
  const labels = visible.map(name => options.get(name)?.label ?? name).join('、')
  return visible.length < protocols.length ? `${labels} 等 ${protocols.length} 项` : labels
}

/** 列表搜索覆盖全部已选协议，包含折叠项及对应分类 */
export function businessProtocolSearch(mapping: MappingInput): string | undefined {
  if (mapping.port == null) return undefined
  if (!mapping.business_protocols?.length) return mapping.server_speaks_first ? '允许目标先发数据 不筛选' : '不筛选'
  const options = mapping.kind === 'udp' ? businessOptions.udp : businessOptions.tcp
  return mapping.business_protocols.map(value => options.get(value)?.search ?? value).join(' ')
}

/** 原生 TCP 始终限制访问方的首包等待时长 */
export function firstDataText(mapping: MappingInput): string {
  const duration = formatDuration((mapping.first_data_timeout_secs ?? defaultFirstDataTimeout) * 1000)
  return mapping.server_speaks_first ? `${duration} · 允许目标先发数据，访问方仍须按时发送首字节` : duration
}
