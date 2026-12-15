/**
 * 目标健康告警只在当前账号范围内选择资源，使用名称和监听地址区分同名路由。
 * 创建时间：2026-12-15T17:19:34+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { computed, ref, shallowRef, watch } from 'vue'
import { getPublicRoutes, type PublicRoute } from '../ingress/public-api'
import { useConsole } from '../store'
import type { EventKind } from './api'

type RouteOption = { value: string; label: string; hint: string }

/** 通知模板和规则列表均可按故障现象检索健康事件。 */
export function healthKeywords(event: string) {
  if (event !== 'native_target_unhealthy' && event !== 'public_target_unhealthy') return ''
  const protocols = '目标端口不通 连接失败 超时 HTTP 502/503 HTTPS TLS WebSocket WS WSS TCP'
  return event === 'native_target_unhealthy' ? protocols + ' UDP 回包' : protocols + ' 业务路由 公网路由 TCPMUX'
}

/** 只保留名称和检查摘要，避免路由中的请求头等配置进入通知表单。 */
function routeOption({ config, id }: PublicRoute): RouteOption {
  const { label, host, listen_port, health_check: check, enabled } = config
  const address = host + ':' + listen_port + (config.kind === 'http' ? config.path || '/' : '')
  const state = !enabled ? '已停用' : !check ? '未开启检查' : check.kind.toUpperCase()
  let hint = ''
  if (!enabled) hint = '该路由已停用，启用路由和健康检查后开始监控。'
  else if (!check) hint = '该路由尚未开启健康检查。可先保存规则，再在业务路由中配置检查。'
  else {
    const protocol = check.kind.toUpperCase()
    hint = protocol + ' 每 ' + check.interval_seconds + ' 秒检查一次，连续失败 ' + check.failure_threshold + ' 次判定异常。'
    if (check.kind === 'http' || check.kind === 'https') {
      hint += check.expected_statuses?.length ? '正常状态码为 ' + check.expected_statuses.join('、') + '。' : '默认接受 200 至 399，502、503 计为失败。'
    }
  }
  return { value: id, label: [label, address, state].filter(Boolean).join(' · '), hint }
}

/** 切换事件、账号或权限时取消旧请求，避免跨账号显示资源。 */
export function useHealthRoutes(event: () => EventKind, selected: () => string | undefined) {
  const state = useConsole()
  const active = computed(() => event() === 'public_target_unhealthy')
  const owner = computed(() => state.account?.username)
  const allowed = computed(() => state.can('page.public') || state.can('page.mappings'))
  const loading = ref(false)
  const options = shallowRef<RouteOption[]>([])
  const error = ref('')
  const hint = computed(() => {
    if (error.value) return error.value
    if (!allowed.value) return '当前账号无法查看路由列表，留空可监控账号下所有已开启健康检查的业务路由。'
    if (loading.value) return '正在读取当前账号的业务路由。'
    const value = selected()
    if (!value) return '留空时监控当前账号下所有已开启健康检查的业务路由。'
    return options.value.find(item => item.value === value)?.hint ?? '原路由不可用，请重新选择。'
  })
  watch([active, owner, allowed], async ([enabled, username, permitted], _, cleanup) => {
    options.value = []
    error.value = ''
    loading.value = false
    if (!enabled || !username || !permitted) return
    const controller = new AbortController()
    cleanup(() => controller.abort())
    loading.value = true
    try {
      const result = await getPublicRoutes(controller.signal)
      if (controller.signal.aborted) return
      options.value = result.routes.flatMap(({ route }) => route.owner === username ? [routeOption(route)] : [])
    } catch {
      if (!controller.signal.aborted) error.value = '业务路由加载失败，留空可监控所有已开启健康检查的路由。'
    } finally {
      if (!controller.signal.aborted) loading.value = false
    }
  }, { immediate: true })
  return { active, loading, options, hint }
}
