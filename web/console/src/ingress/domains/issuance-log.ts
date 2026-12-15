import { api } from '../../api'
import { issuerOptions } from './acme-authority'
import { algorithms } from './acme-options'
import { dnsProviders } from './certificate-renewal-api'

const outcomes = {
  running: { label: '签发中', color: 'processing' },
  issued: { label: '签发成功', color: 'success' },
  failed: { label: '签发失败', color: 'error' },
  superseded: { label: '任务已失效', color: 'default' },
  interrupted: { label: '已中断', color: 'warning' },
}
const stages = {
  prepare: '准备签发', order: '创建订单', challenge: '提交验证', propagation: '等待 DNS 生效',
  validation: '验证域名', download: '下载证书', publish: '应用证书', complete: '完成',
}
const cleanup = {
  not_needed: '无需清理', pending: '清理中', completed: '已清理', failed: '清理失败', unconfirmed: '未确认',
}
const reasons = {
  credential: 'DNS 凭据无效，请检查服务商授权。',
  provider: '服务商请求失败，请检查验证配置。',
  timeout: '签发超时，请核对网络连通性和验证设置。',
  certificate: '签发结果校验失败。',
  unavailable: '签发服务暂不可用。',
  dns_present: '无法写入 DNS 验证记录，请检查凭据及域名解析权限。',
  dns_propagation: 'DNS 验证记录未及时生效，请检查权威解析和等待时间。',
  dns_cleanup: 'DNS 验证记录清理失败，请检查服务商记录删除权限。',
  http_challenge: 'HTTP-01 验证失败，请检查公网 80 端口及验证路径。',
  acme_unauthorized: '域名授权未通过，请检查域名所有权验证配置。',
  acme_rate_limited: '签发机构限制了请求频率，请稍后再试。',
  acme_caa: '域名 CAA 记录未授权当前签发机构。',
  acme_eab: '外部账户绑定失败，请确认签发机构和账户绑定配置。',
  acme_rejected: '签发机构拒绝了申请中的域名。',
  acme_connection: '签发机构无法连接验证服务，请检查公网访问。',
}
export const resultOptions = Object.entries(outcomes).map(([value, item]) => ({ value, label: item.label }))
type LogEntry = {
  started_at: number
  finished_at: number | null
  provider: keyof typeof dnsProviders | 'http01'
  issuer: string
  domain_count: number
  key_algorithm: typeof algorithms[number]
  status: keyof typeof outcomes
  stage: keyof typeof stages
  cleanup: keyof typeof cleanup
  reason: keyof typeof reasons | null
  next_attempt_at: number | null
}

const clock = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'medium' })
function displayTime(value: number | null) {
  return value && Number.isFinite(new Date(value * 1000).getTime()) ? clock.format(value * 1000) : '—'
}

// 只持有结构化展示值。未知诊断代码不可作为原始错误或签发工具输出呈现。
function present(entry: LogEntry) {
  const status = Object.hasOwn(outcomes, entry.status) ? entry.status : undefined
  const { provider } = entry
  const http = provider === 'http01'
  const dns = !http && Object.hasOwn(dnsProviders, provider) ? dnsProviders[provider].label : '其他服务商'
  const warning = http ? undefined : entry.cleanup === 'failed' ? 'TXT 清理失败'
    : entry.cleanup === 'unconfirmed' ? 'TXT 清理未确认' : undefined
  return {
    status, warning,
    outcome: status ? outcomes[status] : { label: '未知状态', color: 'default' },
    stage: Object.hasOwn(stages, entry.stage) ? stages[entry.stage] : '未知阶段',
    cleanup: Object.hasOwn(cleanup, entry.cleanup) ? cleanup[entry.cleanup] : '未知',
    reason: entry.reason && Object.hasOwn(reasons, entry.reason) ? reasons[entry.reason]
      : entry.reason ? '请核对签发设置并稍后重试。' : undefined,
    provider: http ? 'HTTP-01' : 'DNS-01 · ' + dns,
    issuer: issuerOptions.find(item => item.value === entry.issuer)?.label ?? '其他机构',
    algorithm: algorithms.includes(entry.key_algorithm) ? entry.key_algorithm : '—',
    domains: Number.isInteger(entry.domain_count) ? entry.domain_count : '—',
    started: displayTime(entry.started_at),
    finished: displayTime(entry.finished_at),
    retry: displayTime(entry.next_attempt_at),
  }
}
export type IssuanceRecord = ReturnType<typeof present>

export async function readIssuanceLogs(host: string, signal: AbortSignal) {
  const path = '/public-domains/' + encodeURIComponent(host) + '/renewal/logs'
  const result = await api<{ items: LogEntry[] }>(path, 'GET', undefined, signal)
  return result.items.slice(0, 50).map(present)
}
