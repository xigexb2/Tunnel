import { computed, ref, watch } from 'vue'
import type { PublicCertificate } from './certificate-api'
import { domainProblem, normalizeDomain, useCertificateCoverage } from './useCertificateCoverage'

/** 已禁用的证书只能保留在当前域名上，不能用于新关联。 */
export function bindingProblem(row: PublicCertificate, existing = false) {
  if (!row.enabled && !existing) return '已禁用新关联'
  if (!row.fingerprint) return '尚未签发或上传'
  if (!row.downloadable) return '证书材料不可用'
  if (!row.expires_at || row.expires_at * 1000 <= Date.now()) return '证书已过期或有效期未知'
  return ''
}

/** 域名保存和换证共用叶证书校验。更改域名或证书时立即作废上次校验结果。 */
export function useBindingVerification(
  host: () => string, selected: () => PublicCertificate | undefined, existing: () => boolean = () => false,
) {
  const name = computed(() => normalizeDomain(host()))
  const identity = {
    get certificateId() { return selected()?.id ?? '' },
    get fingerprint() { return selected()?.fingerprint },
  }
  const stale = ref(false)
  const { verifying, verificationError, coverage, verify, resetVerification } =
    useCertificateCoverage(identity, () => { stale.value = true })
  const match = computed(() => coverage.value?.get(name.value))
  const issue = computed(() => {
    const row = selected()
    if (!row) return ''
    const problem = bindingProblem(row, existing())
    if (problem) return '「' + row.name + '」' + problem + '，请更换证书。'
    if (!name.value) return '请先填写要关联的域名。'
    const invalid = domainProblem(name.value)
    if (invalid) return invalid
    if (verificationError.value) return verificationError.value + (stale.value ? ' 请刷新证书列表后重试。' : '')
    if (match.value === '未覆盖' || (name.value.startsWith('*.') && match.value === '通配符覆盖')) {
      return '「' + row.name + '」未覆盖 ' + name.value + '。'
        + (name.value.startsWith('*.') ? '证书中须包含相同的通配域名。' : '通配符只覆盖一级子域名。')
    }
    return ''
  })
  const hint = computed(() => {
    if (issue.value) return issue.value
    if (!match.value) return '正在校验证书覆盖范围…'
    return match.value === '直接包含' ? '当前证书直接包含 ' + name.value : '当前证书通过通配符覆盖 ' + name.value
  })

  let timer: number | undefined
  let pending: Promise<boolean> | undefined
  function check() {
    window.clearTimeout(timer)
    if (pending) return pending
    const row = selected()
    const domain = name.value
    if (!row || !domain || domainProblem(domain) || bindingProblem(row, existing())) return Promise.resolve(false)
    stale.value = false
    const task: Promise<boolean> = verify([domain]).then(() => {
      return row === selected() && domain === name.value && !issue.value && !!match.value
        && !bindingProblem(row, existing())
    }).finally(() => {
      if (pending === task) pending = undefined
    })
    pending = task
    return task
  }
  watch([name, selected, existing], (_, __, cleanup) => {
    pending = undefined
    stale.value = false
    resetVerification()
    if (!selected() || issue.value) return
    timer = window.setTimeout(check, 300)
    cleanup(() => window.clearTimeout(timer))
  }, { immediate: true, flush: 'sync' })
  return { verifying, hint, issue, check }
}
