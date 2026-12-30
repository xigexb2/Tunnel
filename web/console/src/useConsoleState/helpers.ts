import { api, ApiError, type MappingConfigVersion, type MappingInput } from '../api'

/** 映射编辑和安全组范围沿用同一版本校验及生效流程，路径自带前导斜杠。 */
export function updateMapping(mapping: MappingInput, revision?: string, signal?: AbortSignal) {
  if (mapping.enabled && revision !== undefined) {
    return api<MappingConfigVersion>('/mapping-changes', 'POST', { expected_revision: revision, mapping }, signal)
  }
  const query = new URLSearchParams({ expected_revision: revision ?? '0' })
  return api<MappingConfigVersion>('/mappings' + mapping.path + '?' + query, 'PUT', mapping, signal)
}

export function preserveMappingDraft(reason: unknown): never {
  if (reason instanceof ApiError && reason.status === 409) {
    throw new Error(`${reason.message}。当前编辑内容已保留。关闭后重新打开可读取最新版本。`)
  }
  throw reason
}

/** 为不需要用户配置公开路径的原生映射生成稳定的内部资源标识。 */
export function newNativeMappingPath(): string {
  const bytes = new Uint8Array(16)
  globalThis.crypto.getRandomValues(bytes)
  const suffix = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
  return '/native-' + suffix
}
