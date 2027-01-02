import type { ConfigurationEvent, ConfigurationKind, ConfigurationPhase } from './api'
import { matchesKeyword } from '../../lists/useListPage'

const kinds: Record<ConfigurationKind, string> = {
  mapping: '映射', visitor: '访问授权', device_runtime: '客户端扩展配置', native_group: '原生负载组', public_route: '公网路由', endpoint: 'Endpoint 入口节点',
}

export const configurationKinds = Object.entries(kinds).map(([value, label]) => ({ value, label }))
export const configurationKind = (kind: string) => label(kinds, kind, '未知资源类型')

const phases: Record<ConfigurationPhase, { text: string; color?: string }> = {
  persisted: { text: '已保存' },
  dispatched: { text: '已下发', color: 'blue' },
  prepared: { text: '客户端已就绪', color: 'blue' },
  committed: { text: '已提交', color: 'processing' },
  applied: { text: '配置已在客户端生效', color: 'green' },
  platform_applied: { text: '平台已生效', color: 'green' },
  failed: { text: '应用失败', color: 'red' },
  superseded: { text: '已被新版本取代', color: 'orange' },
}

export function configurationPhase(phase: string) {
  return Object.hasOwn(phases, phase) ? phases[phase as ConfigurationPhase] : { text: phase ? '未知阶段' : '—', color: undefined }
}

export const configurationPhases = Object.entries(phases).map(([value, phase]) => ({ value, label: phase.text }))

const actions: Record<string, string> = {
  create: '新建', update: '更新', delete: '删除', drain: '排空', publish: '发布', replace: '替换',
  enable: '启用', disable: '停用', save: '保存', grant: '授权', revoke: '撤销', apply: '应用', configure: '配置',
  clear: '清除',
  security_group_bind: '绑定 Endpoint 安全组', security_group_clear: '清除 Endpoint 安全组',
}

const results: Record<string, string> = {
  ok: '成功', success: '成功', accepted: '已接受', rejected: '客户端拒绝', timeout: '等待客户端确认超时',
  device_offline: '客户端离线', disconnected: '客户端连接已断开', unsupported: '客户端不支持此配置',
  stale_session: '会话已经更新', version_conflict: '配置版本已变化', superseded: '已被新版本取代',
  prepare_rejected: '客户端准备失败', apply_failed: '客户端应用失败', dispatch_failed: '下发失败',
  saved: '已保存', sent: '已发送', prepare: '已通知客户端准备', recovered: '恢复配置准备', resumed: '恢复处理已保存的配置',
  newer_revision: '存在更新版本', newer_operation: '存在更新操作',
  listener_applied: '监听已应用', listener_rejected: '客户端拒绝监听配置', listener_activation_failed: '监听启用失败',
  lease_active: '访问授权已生效',
  send_failed: '发送失败', ack_failed: '读取客户端确认结果失败', ack_timeout: '等待客户端确认超时',
  device_applied: '客户端确认已应用', device_apply_failed: '客户端应用失败', prepare_not_accepted: '客户端尚未确认就绪',
  group_saved: '负载组已保存', group_replaced: '负载组已替换', group_write_failed: '负载组保存失败',
  group_mapping_removed: '负载组关联的映射已移除', public_route_removed: '公网路由已移除',
  gateway_port_denied: '网关端口未授权', gateway_reservation_failed: '网关监听预留失败',
  gateway_listening: '网关监听已就绪', gateway_disabled: '网关已停用路由', gateway_removed: '网关已移除路由',
  endpoint_ingress_configured: '已登记端点入口配置，监听状态以端点回执为准',
  public_listener_unavailable: '公网监听未就绪', gateway_snapshot_unavailable: '网关路由快照不可用',
  snapshot_install: '已下发配置快照', snapshot_installed: '客户端已应用配置快照', snapshot_rejected: '客户端拒绝应用配置快照',
}

function label(catalog: Record<string, string>, value: string | null, fallback: string) {
  if (!value) return '—'
  return Object.hasOwn(catalog, value) ? catalog[value] : fallback
}

export const configurationAction = (action: string) => label(actions, action, '未知操作')

const updatedVisitorResults: Record<string, string> = {
  disable: '访问授权已停用',
  clear: '访问监听配置已清除',
  delete: '访问授权已删除',
}

export function configurationResult({ kind, action, result }: Pick<ConfigurationEvent, 'kind' | 'action' | 'result'>) {
  // 停用或删除后，客户端会确认移除路径的配置，服务端仍记录同一个租约结果码
  if (kind === 'visitor' && result === 'lease_active' && Object.hasOwn(updatedVisitorResults, action)) {
    return updatedVisitorResults[action]
  }
  return label(results, result, '未知结果')
}

export function configurationKeywordCodes(keyword?: string) {
  if (!keyword?.trim()) return ''
  return [...new Set([
    ...configurationKinds.map(({ value, label }) => [value, label]),
    ...configurationPhases.map(({ value, label }) => [value, label]),
    ...Object.entries(actions),
    ...Object.entries(results),
    ...Object.values(updatedVisitorResults).map(text => ['lease_active', text]),
  ].filter(([, label]) => matchesKeyword(keyword, label)).map(([code]) => code))].join(',')
}
