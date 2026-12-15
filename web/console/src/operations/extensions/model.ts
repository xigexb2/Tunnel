/** 设备扩展的编辑与传输模型，字段与 tunnel-protocol 的 Profile 对应。 */
export const pluginLabels = {
  static_file: '静态文件',
  unix_domain_socket: 'Unix 套接字',
  http_proxy: 'HTTP 正向代理',
  socks5: 'SOCKS5 代理',
  http2http: 'HTTP → HTTP',
  http2https: 'HTTP → HTTPS',
  https2http: 'HTTPS → HTTP',
  https2https: 'HTTPS → HTTPS',
  tls2raw: 'TLS → TCP',
} as const

export type PluginType = keyof typeof pluginLabels

/** 编辑器只保留当前类型的有效字段，密码和证书均引用设备本机路径。 */
export interface Plugin {
  type: PluginType
  listen: string
  local_path?: string
  strip_prefix?: string
  directory_listing?: boolean
  http_user?: string
  http_password_file?: string
  unix_path?: string
  username?: string
  password_file?: string
  allowed_targets?: Record<string, string>
  allow_bind?: boolean
  allow_udp?: boolean
  upstream?: string
  rewrite_host?: string
  request_headers?: Record<string, string>
  tls_cert_file?: string
  tls_key_file?: string
  tls_server_name?: string
  tls_ca_file?: string
}

/** 提供端填写本机监听，访问端填写获授权的 STCP 映射路径。 */
export interface VirtualNetwork {
  role: 'provider' | 'visitor'
  local_ip: string
  destination_ip: string
  key_file: string
  listen?: string
  path?: string
}

export interface ExtensionProfile {
  plugins: Plugin[]
  virtual_networks: VirtualNetwork[]
}
