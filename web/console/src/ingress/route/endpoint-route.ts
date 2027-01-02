/** 业务路由的端点协议选择、服务端字段隔离和提交前校验。 */
import { computed, watch } from 'vue'
import type { EndpointNode } from '../../endpoints/api'
import { SERVER_PROVIDER } from '../../operations/server-provider'
import { endpointProtocols, publicRouteKinds, type EndpointProtocol, type PublicDomain, type PublicKind, type PublicRouteConfig } from '../public-api'
import type { RouteDraft } from './public-route-draft'
import { parseWebTarget } from './web-target'

type RouteChoice = PublicKind | EndpointProtocol
const help: Record<RouteChoice, string> = {
  http: '按域名和路径转发请求，支持 WebSocket 升级。开启 HTTPS 后由入口卸载 TLS。',
  https: '网关按 SNI 域名分流，目标服务提供证书。同一端口上，透传和 TLS 终止须使用不同域名。',
  tcpmux: '同一 TCP 端口可承载多条路由，网关按 HTTP CONNECT 的目标名称分流。',
  tcp: '端点接收 TCP 连接，客户端将数据转发至目标 TCP 服务。',
  tls: '端点使用业务域名证书卸载 TLS，客户端连接明文 TCP 目标。',
  udp: '端点接收 UDP 数据报，客户端负责转发到目标 UDP 服务。',
  quic: '端点使用业务域名证书建立 QUIC 连接，每条双向流对应一条目标 TCP 连接。',
}

export function routeChoice(config: PublicRouteConfig): RouteChoice {
  if (config.ingress_endpoints?.length && config.kind === 'tcpmux') return config.endpoint_protocol ?? 'tcp'
  return config.kind
}

/** 不可用的已选节点保留在表单，确保用户可以明确撤销绑定。 */
export function endpointOptionsFor(nodes: EndpointNode[], selected: string[]) {
  const known = new Set(nodes.map(node => node.id))
  const options = nodes.filter(node => node.enabled || selected.includes(node.id))
    .map(node => ({
      value: node.id,
      label: node.name + (!node.enabled ? '（已停用）' : node.status === 'offline' ? '（离线）' : ''),
      disabled: selected.length >= 64 && !selected.includes(node.id),
    }))
  for (const id of selected) {
    if (!known.has(id)) options.push({ value: id, label: id + '（不可用）', disabled: false })
  }
  return options
}

export function requiresCertificate(config: PublicRouteConfig) {
  return (config.kind === 'http' && config.web_tls) || config.endpoint_protocol === 'tls' || config.endpoint_protocol === 'quic'
}

/** 仅在当前账号已登记的精确域名没有证书时，查找同账号一级通配证书。 */
export function domainCertificate(domains: PublicDomain[], host: string) {
  const exact = domains.find(domain => domain.host === host)
  const suffix = host.split('.').slice(1).join('.')
  if (!exact || exact.certificate || !suffix.includes('.') || host.startsWith('*.') || /^[\d.]+$/.test(host)) {
    return exact?.certificate
  }
  return domains.find(domain => domain.host === '*.' + suffix && domain.owner === exact.owner)?.certificate
}

export function useEndpointRoute(draft: RouteDraft) {
  const atEndpoint = computed(() => draft.ingressEndpoints.length > 0)
  const protocol = computed(() => atEndpoint.value && draft.kind === 'tcpmux' ? draft.endpointProtocol ?? 'tcp' : undefined)
  const choices = computed(() => atEndpoint.value ? [publicRouteKinds[0], ...endpointProtocols] : publicRouteKinds)
  const choice = computed<RouteChoice>({
    get: () => protocol.value ?? draft.kind,
    set(value) {
      if (value === 'http' || value === 'https' || value === 'tcpmux') {
        draft.kind = value
      } else {
        draft.kind = 'tcpmux'
        draft.endpointProtocol = value
      }
    },
  })
  const kindHelp = computed(() => help[choice.value])
  const showCertificate = computed(() => (draft.kind === 'http' && draft.webTls)
    || protocol.value === 'tls' || protocol.value === 'quic')
  watch(atEndpoint, selected => {
    if (!selected) return
    if (draft.kind === 'https') {
      draft.kind = 'http'
      draft.webTls = true
    }
    if (draft.provider === SERVER_PROVIDER) draft.provider = ''
  }, { immediate: true })

  // 切换入口时保留服务端草稿，避免保存后悄悄失去已有认证或代理规则。
  const conflict = computed(() => {
    if (!atEndpoint.value) return ''
    const fields = []
    if (draft.username || draft.routeUser || draft.password) fields.push('Basic 认证')
    if (draft.backends.length) fields.push('其他后端')
    if (draft.requestHeaders.length || draft.responseHeaders.length) fields.push('请求头或响应头规则')
    if (draft.webProxy) fields.push('高级反向代理配置')
    if (draft.health.kind !== 'off') fields.push('健康检查')
    if (draft.forwardSourceAddress) fields.push('转发来源地址')
    if (draft.redirectHttps && draft.webTls) fields.push('强制 HTTPS 跳转')
    if (draft.passthrough) fields.push('CONNECT 透传')
    return fields.length ? '切换到端点前，请先在服务端模式移除' + fields.join('、') + '。' : ''
  })
  function validateEndpoint(target: string) {
    if (!atEndpoint.value) return
    if (conflict.value) throw new Error(conflict.value)
    if (!draft.provider || draft.provider === SERVER_PROVIDER) throw new Error('请选择目标客户端')
    if (draft.kind === 'http') {
      const { scheme, path } = parseWebTarget(target)
      if ((scheme && scheme !== 'http') || path) throw new Error('端点上游仅支持主机和端口或不含路径的 HTTP 地址')
    }
  }
  return { atEndpoint, protocol, choices, choice, kindHelp, showCertificate, conflict, validateEndpoint }
}
