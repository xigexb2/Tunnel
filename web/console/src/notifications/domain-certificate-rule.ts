/**
 * 仅加载当前账号的证书摘要，按每条告警规则独立计算到期提示。
 * 创建时间：2026-12-15T17:50:46+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { computed, ref, shallowRef, watch } from 'vue'
import { getPublicDomains } from '../ingress/public-api'
import { useConsole } from '../store'
import type { EventKind } from './api'
import { domainCertificateEvent, within } from './rule-policy'

type CertificateOption = { value: string; label: string; expiresAt: number }

/** 状态仅提示当前证书是否落在预警期内，通知触发和解除由服务端按规则判定。 */
export function useDomainCertificates(event: () => EventKind, selected: () => string | undefined, days: () => number | undefined) {
  const state = useConsole()
  const active = computed(() => event() === domainCertificateEvent)
  const owner = computed(() => state.account?.username)
  const allowed = computed(() => state.can('page.public') || state.can('page.mappings'))
  const options = shallowRef<CertificateOption[]>([])
  const loading = ref(false)
  const error = ref('')
  const hint = computed(() => {
    const value = selected()
    const fallback = value ? '可保留原有域名或清空后监控全部证书。' : '留空时监控当前账号下的所有业务证书。'
    if (!allowed.value) return '当前账号没有域名列表查看权限。' + fallback
    if (loading.value) return '正在读取业务域名证书。'
    if (error.value) return error.value + fallback
    if (!value) return options.value.length ? fallback : '当前账号暂无业务域名证书。留空可监控后续添加的证书。'
    const current = options.value.find(option => option.value === value)
    if (!current) return '原证书不可用，请重新选择业务域名或清空范围。'
    const expiry = new Date(current.expiresAt * 1000).toLocaleString('zh-CN')
    const remaining = current.expiresAt - Date.now() / 1000
    if (remaining <= 0) return '证书已于 ' + expiry + ' 到期，请尽快更新。'
    const threshold = days() ?? 0
    const status = within(threshold, 1, 90) && remaining <= threshold * 86400 ? '已进入预警期。' : ''
    return '证书将于 ' + expiry + ' 到期。' + status
  })

  // 切换账号、事件或撤销查看权限时立即丢弃旧列表。
  watch([active, owner, allowed], async ([enabled, username, permitted], _, cleanup) => {
    options.value = []
    error.value = ''
    loading.value = false
    if (!enabled || !username || !permitted) return
    const controller = new AbortController()
    cleanup(() => controller.abort())
    loading.value = true
    try {
      const rows = await getPublicDomains(controller.signal)
      if (controller.signal.aborted) return
      options.value = rows.flatMap(({ owner, certificate, host }) => owner === username && certificate
        ? [{ value: certificate.resource_id, label: host, expiresAt: certificate.expires_at }] : [])
    } catch {
      if (!controller.signal.aborted) error.value = '业务域名证书列表加载失败。'
    } finally {
      if (!controller.signal.aborted) loading.value = false
    }
  }, { immediate: true })
  return { active, options, loading, hint }
}
