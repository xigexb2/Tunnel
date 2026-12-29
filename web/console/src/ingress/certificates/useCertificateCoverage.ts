import { onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { ApiError } from '../../api'
import { verifyCertificateDomains } from './certificate-api'

type CertificateIdentity = { certificateId: string; fingerprint?: string | null }
type Match = '直接包含' | '通配符覆盖' | '未覆盖'

export function normalizeDomain(value: string) {
  return value.trim().toLowerCase().replace(/[\u200B\u200C\u200D\u2060\uFEFF]/gu, '').replace(/[.。]$/u, '')
}

export function domainProblem(name: string) {
  const parts = name.replace(/^\*\./, '').split('.')
  if (name.length > 253 || parts.length < 2 || parts.length > 32
    || parts.some(part => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))
    || !/[a-z]/.test(parts.at(-1) ?? '')) {
    return '请输入完整域名，不含协议、端口或路径。国际化域名请使用 Punycode'
  }
}

/** 单域名查询与清单核对使用独立请求，证书替换后立即丢弃原结果。 */
export function useCertificateCoverage(certificate: CertificateIdentity, refresh: () => void) {
  const verifying = ref(false)
  const verificationError = ref('')
  const coverage = shallowRef<Map<string, Match>>()
  let request: AbortController | undefined

  function resetVerification() {
    request?.abort()
    request = undefined
    verifying.value = false
    coverage.value = undefined
    verificationError.value = ''
  }
  watch([() => certificate.certificateId, () => certificate.fingerprint], resetVerification, { flush: 'sync' })
  onBeforeUnmount(resetVerification)

  async function verify(names: string[]) {
    resetVerification()
    if (!names.length || !certificate.fingerprint) return
    const current = new AbortController()
    request = current
    verifying.value = true
    try {
      const result = await verifyCertificateDomains(certificate.certificateId, names, current.signal)
      if (current.signal.aborted) return
      if (result.fingerprint !== certificate.fingerprint) {
        refresh()
        throw new Error('证书已更新，请重新校验。')
      }
      const matches = new Map<string, Match>()
      for (const { domain, matched, exact } of result.items) {
        if (typeof matched !== 'boolean' || typeof exact !== 'boolean' || (exact && !matched)) {
          throw new Error('返回的域名校验结果无效，请重试。')
        }
        matches.set(domain, exact ? '直接包含' : matched ? '通配符覆盖' : '未覆盖')
      }
      if (result.items.length !== names.length || names.some(name => !matches.has(name))) {
        throw new Error('返回的域名校验结果不完整，请重试。')
      }
      coverage.value = matches
    } catch (reason) {
      if (current.signal.aborted) return
      if (reason instanceof ApiError && (reason.status === 404 || reason.status === 409)) refresh()
      verificationError.value = reason instanceof Error ? reason.message : '校验证书域名失败，请重试。'
    } finally {
      if (request === current) {
        request = undefined
        verifying.value = false
      }
    }
  }
  return { verifying, verificationError, coverage, resetVerification, verify }
}
