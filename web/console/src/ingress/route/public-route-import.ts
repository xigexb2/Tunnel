import { Modal } from 'ant-design-vue'
import type { NginxCandidate } from '../nginx'
import type { Client } from '../../api'
import { SERVER_PROVIDER } from '../../operations/server-provider'
import type { PublicDomain } from '../public-api'
import { copyProxy, type RouteDraft } from './public-route-draft'

type ImportOptions = {
  draft: RouteDraft
  domains: PublicDomain[]
  devices: Client[]
  confirm: boolean
  onApplied: (message: string) => void
}

/** 只填入可核对的业务配置。客户端须来自当前账号可选列表，证书仍由域名管理提供。 */
export function importRoute(candidate: NginxCandidate, options: ImportOptions) {
  if (candidate.diagnostics.some(item => item.level === 'error')) return
  const { config, targets } = candidate
  const { draft, devices, domains } = options
  const resolveProvider = (provider?: string) => provider === SERVER_PROVIDER ? provider : devices.find(device => device.id === provider)?.id
  function apply() {
    const main = targets[0] ?? config.target ?? ''
    const host = config.host ? domains.find(domain => domain.host === config.host)?.host : draft.host
    const provider = resolveProvider(config.provider) ?? draft.provider
    const backends = targets.slice(1).map((target, index) => ({
      id: index + 1, target,
      provider: resolveProvider(config.backends?.[index]?.provider)
        ?? draft.backends.find(backend => backend.target === target)?.provider ?? provider,
    }))
    Object.assign(draft, {
      kind: 'http', label: config.label || draft.label, host: host ?? '',
      listenPort: config.listen_port, webTls: config.web_tls ?? false,
      webHttp3: config.web_http3 ?? false, redirectHttps: config.force_https ?? false,
      path: config.path ?? '/', provider, target: main, backends,
      requestHeaders: (config.request_header_rules ?? []).map(rule => ({ ...rule })),
      responseHeaders: (config.response_header_rules ?? []).map(rule => ({ ...rule })),
      webProxy: copyProxy(config.web_proxy),
    })
    const domainTip = !host && config.host ? '未找到已登记的域名 ' + config.host + '，请另选或先登记。' : ''
    options.onApplied('已填入表单，尚未保存。' + domainTip + '请核对业务域名、监听端口和各上游的提供端。')
  }
  if (!options.confirm) return apply()
  Modal.confirm({
    title: '将配置填入当前路由？', content: '将替换路由名称、域名、监听端口、路径、上游和代理配置。原有认证、工作中继和健康检查设置会保留。',
    okText: '填入表单', cancelText: '取消', centered: true, maskClosable: false, autoFocusButton: 'cancel', onOk: apply,
  })
}
