/**
 * 兼容客户端管理接口，读取配置摘要并加密提交包含凭据的更新。
 *
 * 创建时间：2026-12-11T22:28:45+08:00
 * 版本：0.0.1
 * 作者：xigexb
 */
import { credentialApi } from '../accounts/credential-api'
import { api } from '../api'
import type {
  CompatFrpMaterials, CompatFrpSettings, CompatFrpSettingsInput,
  CompatNeutrinoMaterials, CompatNeutrinoSettings, CompatNeutrinoSettingsInput,
  CompatTlsCertificateInput,
} from '../generated/openapi'

export type {
  CompatFrpMaterials as FrpCompatSecrets,
  CompatFrpSettings as FrpCompatSettings,
  CompatFrpSettingsInput as FrpCompatUpdate,
  CompatNeutrinoCredential as NeutrinoCredential,
  CompatNeutrinoMappingInput as NeutrinoMapping,
  CompatNeutrinoMaterials as NeutrinoCompatSecrets,
  CompatNeutrinoSettings as NeutrinoCompatSettings,
  CompatNeutrinoSettingsInput as NeutrinoCompatUpdate,
  CompatTlsCertificateInput,
} from '../generated/openapi'

/** 兼容客户端管理 API 的资源路径。 */
const base = '/settings/compat-clients'

/** 获取 FRP 配置摘要，读取请求受页面及当前会话取消信号约束。 */
export function getFrpCompatSettings(signal?: AbortSignal) {
  return api<CompatFrpSettings>(base + '/frp', 'GET', undefined, signal)
}

/** 加密提交 FRP 配置，省略凭据字段时保留已有值，传入 null 时清除。 */
export function saveFrpCompatSettings(input: CompatFrpSettingsInput, signal?: AbortSignal) {
  return credentialApi<CompatFrpSettings>(base + '/frp', 'PUT', input, signal)
}

/** 响应管理员的显式查看操作，读取 FRP 凭据。 */
export function revealFrpCompatSettings(signal?: AbortSignal) {
  return api<CompatFrpMaterials>(base + '/frp/reveal', 'POST', undefined, signal)
}

/** 为 FRP 生成证书和私钥，返回持久化后的配置摘要。 */
export function generateFrpCompatTlsCertificate(input: CompatTlsCertificateInput, signal?: AbortSignal) {
  return api<CompatFrpSettings>(base + '/frp/tls-certificate', 'POST', input, signal)
}

/** 获取中微子穿透配置摘要，读取请求受页面及当前会话取消信号约束。 */
export function getNeutrinoCompatSettings(signal?: AbortSignal) {
  return api<CompatNeutrinoSettings>(base + '/neutrino', 'GET', undefined, signal)
}

/** 加密提交中微子穿透配置，省略凭据字段时保留已有值，传入 null 时清除。 */
export function saveNeutrinoCompatSettings(input: CompatNeutrinoSettingsInput, signal?: AbortSignal) {
  return credentialApi<CompatNeutrinoSettings>(base + '/neutrino', 'PUT', input, signal)
}

/** 响应管理员的显式查看操作，读取中微子穿透凭据。 */
export function revealNeutrinoCompatSettings(signal?: AbortSignal) {
  return api<CompatNeutrinoMaterials>(base + '/neutrino/reveal', 'POST', undefined, signal)
}

/** 为中微子穿透生成证书和私钥，返回持久化后的配置摘要。 */
export function generateNeutrinoCompatTlsCertificate(input: CompatTlsCertificateInput, signal?: AbortSignal) {
  return api<CompatNeutrinoSettings>(base + '/neutrino/tls-certificate', 'POST', input, signal)
}
