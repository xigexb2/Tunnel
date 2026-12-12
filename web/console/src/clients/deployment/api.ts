/**
 * 定义客户端部署请求并下载经过授权的配置与证书附件。
 * author: xigexb
 * data: 2026-12-12T13:33:24+08:00
 * since: 0.0.2
 */
/**
 * 交换客户端部署选项、敏感配置及下载附件。
 * 创建时间：2026-12-12T13:33:24+08:00
 * 版本：0.0.2
 * 作者：xigexb
 */
import { api } from '../../api'
import { credentialApi, credentialAttachment } from '../../accounts/credential-api'

export type ClientKind = 'native' | 'frp' | 'neutrino'
export type FrpTransport = 'tcp' | 'websocket' | 'wss' | 'kcp' | 'quic'
export type DeploymentProxy = {
  name: string
  type: 'tcp' | 'udp'
  local_host: string
  local_port: number | null
  remote_port: number | null
}

export interface DeploymentOptions {
  host: string
  port: number
  web_port: number
  legacy_neutrino: { index: number; client_id: string }[]
  frp_transports: FrpTransport[]
  neutrino_tls: boolean
  neutrino_plain: boolean
  neutrino_revision: number
}

export interface DeploymentDraft {
  host?: string
  port?: number
  web_port?: number
  legacy_index?: number
  revision?: number
  tls?: boolean
  transport?: FrpTransport
  proxies?: DeploymentProxy[]
}

export interface DeploymentPreview {
  filename: string
  config: string
  files: string[]
  host: string
  port: number
}

/** 绑定当前设备路径，服务端同时校验密钥权限和设备归属。 */
export function deploymentApi(id: string) {
  const path = '/clients/' + encodeURIComponent(id) + '/deployment'
  return {
    options: (signal: AbortSignal) => api<DeploymentOptions>(path + '/options', 'GET', undefined, signal),
    preview: (draft: DeploymentDraft, signal: AbortSignal) =>
      credentialApi<DeploymentPreview>(path, 'POST', { ...draft, artifact: 'preview' }, signal),
    download: (draft: DeploymentDraft, file: string | undefined, password: string | undefined, signal: AbortSignal) =>
      credentialAttachment(path, { ...draft, artifact: file ? 'file' : 'bundle', file, jks_password: password }, signal),
  }
}

/** 仅遮蔽认证字段的值，复制和下载仍使用服务端生成的完整配置。 */
export function maskedConfiguration(text: string) {
  return text.replace(/^(\s*(?:client_key\s*:|license-key\s*:|auth\.token\s*=)\s*).*$/gm, '$1"••••••••"')
}

/** 浏览器保留文件名，部署包内的目录由服务端归档。 */
export function saveAttachment(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = name.split('/').pop() || name
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
