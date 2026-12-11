/**
 * 生成官方 frpc v0.72.0 和中微子 Proxy 2.0.3 可读取的客户端配置。
 * 创建时间：2026-12-11T22:34:48+08:00
 * 版本：0.0.1
 * 作者：xigexb
 */
import type { FrpCompatSettings, NeutrinoCredential } from './api'

export type FrpTransport = 'tcp' | 'websocket' | 'wss' | 'kcp' | 'quic'

export interface FrpcConfigDraft {
  host: string
  port: number
  transport: FrpTransport
  caFile: string
  localHost: string
  localPort: number
  remotePort: number
  proxyProtocol: 'tcp' | 'udp'
  oidc?: { clientId: string; clientSecret: string; audience: string; tokenEndpoint: string }
}

export interface NeutrinoClientDraft {
  host: string
  port: number
  tls: boolean
  truststorePassword?: string
}

/** 下载的信任库文件名与管理 API 一致，路径相对于客户端工作目录。 */
const neutrinoTruststoreFile = './neutrino-trust.jks'

/** Solon 从同一配置读取该值，用它恢复凭据中的字面美元符号。 */
const neutrinoLiteralDollarKey = 'tunnel-config-export-dollar'

/** 序列化 TOML 字符串，同时避免触发 frpc 解析 TOML 前的 Go 模板展开。 */
function tomlString(value: string) {
  return JSON.stringify(value).replaceAll('\u007f', '\\u007F').replace(/\{(?=\{)/g, '\\u007B')
}

/** 产生 YAML 双引号标量，并让 Solon 把配置值内的变量标记按字面值读取。 */
function yamlString(value: string) {
  // Solon 替换表达式后从替换结果之后继续扫描，因此这里生成的美元符号不会再次展开。
  return JSON.stringify(value.replace(/\$\{/g, () => '${' + neutrinoLiteralDollarKey + '}{'))
    .replace(/[\u007f-\u009f\u2028\u2029\ufeff]/g, character =>
      '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'))
}

/** HTTPS 业务复用控制监听时，用 FRP 自定义字节区分控制 TLS。 */
export function frpSharesHttps(settings: FrpCompatSettings) {
  return settings.https === settings.control
}

/** 生成可供官方 frpc 读取的配置，业务代理使用管理员在预览中指定的目标。 */
export function renderFrpcConfig(settings: FrpCompatSettings, draft: FrpcConfigDraft, token?: string | null) {
  const scopes = [settings.auth_heartbeats && 'HeartBeats', settings.auth_new_work_conns && 'NewWorkConns']
    .filter(Boolean)
  const lines = [
    `serverAddr = ${tomlString(draft.host)}`,
    `serverPort = ${draft.port}`,
    '',
    `auth.method = ${tomlString(settings.auth_oidc_json_configured ? 'oidc' : 'token')}`,
  ]
  if (token != null) lines.push(`auth.token = ${tomlString(token)}`)
  if (scopes.length) lines.push(`auth.additionalScopes = ${JSON.stringify(scopes)}`)
  if (settings.auth_oidc_json_configured) {
    lines.push(
      `auth.oidc.clientID = ${tomlString(draft.oidc?.clientId ?? '')}`,
      `auth.oidc.clientSecret = ${tomlString(draft.oidc?.clientSecret ?? '')}`,
      `auth.oidc.audience = ${tomlString(draft.oidc?.audience ?? '')}`,
      `auth.oidc.tokenEndpointURL = ${tomlString(draft.oidc?.tokenEndpoint ?? '')}`,
    )
  }

  lines.push(
    '',
    `transport.protocol = ${tomlString(draft.transport)}`,
    `transport.wireProtocol = ${tomlString(settings.wire_protocol === 'v2' ? 'v2' : 'v1')}`,
    `transport.tcpMux = ${settings.tcp_mux}`,
    'transport.tls.enable = true',
  )
  if (draft.caFile) lines.push(`transport.tls.trustedCaFile = ${tomlString(draft.caFile)}`)
  if (draft.transport === 'tcp' && frpSharesHttps(settings)) {
    lines.push('transport.tls.disableCustomTLSFirstByte = false')
  }
  if (settings.tls_trusted_ca_pem_configured) {
    lines.push('transport.tls.certFile = "./frpc-cert.pem"', 'transport.tls.keyFile = "./frpc-key.pem"')
  }

  lines.push(
    '',
    '[[proxies]]',
    'name = "tunnel-service"',
    `type = ${tomlString(draft.proxyProtocol)}`,
    `localIP = ${tomlString(draft.localHost)}`,
    `localPort = ${draft.localPort}`,
    `remotePort = ${draft.remotePort}`,
    '',
  )
  return lines.join('\n')
}

/** 根据所选凭据和监听生成客户端工作目录中的 app.yml。 */
export function renderNeutrinoClientConfig(draft: NeutrinoClientDraft, credential: NeutrinoCredential) {
  const lines = [
    'neutrino:',
    '  proxy:',
    '    tunnel:',
    `      server-ip: ${yamlString(draft.host)}`,
    `      server-port: ${draft.port}`,
    `      ssl-enable: ${draft.tls}`,
    `      license-key: ${yamlString(credential.license_key)}`,
    `      client-id: ${yamlString(credential.client_id)}`,
  ]
  if (draft.tls) {
    lines.push(
      `      jks-path: ${yamlString(neutrinoTruststoreFile)}`,
      `      key-store-password: ${draft.truststorePassword ? yamlString(draft.truststorePassword) : '"${STORE_PASS}"'}`,
    )
  }
  const values = [draft.host, credential.license_key, credential.client_id, draft.tls ? draft.truststorePassword : undefined]
  if (values.some(value => value?.includes('${'))) lines.unshift(`${neutrinoLiteralDollarKey}: "$"`)
  return [...lines, ''].join('\n')
}
