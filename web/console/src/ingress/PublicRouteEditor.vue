<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Checkbox, Modal } from 'ant-design-vue'
import type { Client, RelayProtocol } from '../api'
import MappingRelayField from '../operations/MappingRelayField.vue'
import MappingCompressionField from '../operations/MappingCompressionField.vue'
import TargetSocketField from '../target-presets/TargetSocketField.vue'
import { validPort } from '../operations/mapping-editor/mapping-target'
import PublicRouteListenerFields from './route/PublicRouteListenerFields.vue'
import { publicRouteKinds, type PublicBackend, type PublicDomain, type PublicEndpoints, type PublicHealthCheck,
  type PublicRoute, type PublicRouteConfig } from './public-api'

const props = defineProps<{
  route?: PublicRoute
  domains: PublicDomain[]
  devices: Client[]
  endpoints: PublicEndpoints
  busy: boolean
  error: string
}>()
const emit = defineEmits<{
  close: []
  domains: []
  save: [config: PublicRouteConfig, password?: string]
}>()
const original = props.route?.config
type ProxyProtocol = NonNullable<PublicRouteConfig['proxy_protocol']>
const maxExtraBackends = 7
let nextBackendId = 0
const draft = reactive({
  label: original?.label ?? '', host: original?.host ?? props.domains[0]?.host ?? '',
  provider: original?.provider ?? '', target: original?.target ?? '',
  backends: (original?.backends ?? []).map(backend => ({ ...backend, id: ++nextBackendId })),
  kind: original?.kind ?? 'http', enabled: original?.enabled ?? true,
  listenPort: original?.kind === 'http' ? original.listen_port ?? undefined : undefined,
  tcpmuxPort: original?.kind === 'tcpmux' ? original.listen_port ?? undefined : undefined,
  webTls: original?.web_tls ?? false, webHttp3: original?.web_http3 ?? false,
  path: original?.path ?? '/', username: original?.username ?? '', routeUser: original?.route_user ?? '',
  rewriteHost: original?.rewrite_host ?? '', password: '',
  forceHttps: original?.force_https ?? false, passthrough: original?.connect_passthrough ?? false,
  proxyProtocol: original?.proxy_protocol ?? 'off' as 'off' | ProxyProtocol,
  relayProtocol: original?.relay_protocol ?? undefined as RelayProtocol | undefined,
  relayCompression: original?.relay_compression ?? undefined as boolean | undefined,
  requestHeaders: lines(original?.request_headers), responseHeaders: lines(original?.response_headers),
  healthKind: original?.health_check?.kind ?? 'off' as 'off' | PublicHealthCheck['kind'],
  healthInterval: original?.health_check?.interval_seconds ?? 10 as number | null,
  healthTimeout: original?.health_check?.timeout_seconds ?? 3 as number | null,
  healthThreshold: original?.health_check?.failure_threshold ?? 3 as number | null,
  healthPath: original?.health_check?.path ?? '/',
  healthHeaders: lines(original?.health_check?.headers),
})
const validation = ref('')
const initialDraft = JSON.stringify(draft)
const legacyWebEntry = original?.kind === 'http' && original.listen_port == null
const isTcpmux = computed(() => draft.kind === 'tcpmux')
const listenerPort = computed({
  get: () => isTcpmux.value ? draft.tcpmuxPort : draft.listenPort,
  set: port => {
    if (isTcpmux.value) draft.tcpmuxPort = port
    else draft.listenPort = port
  },
})
const domainOptions = computed(() => props.domains.map(({ host }) => ({ label: host, value: host })))
const certificate = computed(() => props.domains.find(domain => domain.host === draft.host)?.certificate)
const expires = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium' })
const certificateStatus = computed(() => {
  const expiry = certificate.value?.expires_at
  if (!expiry) return '此域名未上传证书'
  if (expiry * 1000 <= Date.now()) return '此域名的证书已过期'
  return `证书有效期至 ${expires.format(expiry * 1000)}`
})
const providerOptions = computed(() => props.devices.map(item => ({
  label: `${item.label}（${item.online ? '在线' : '离线'}）`, value: item.id,
})))
const relayProviders = computed(() => {
  const providers = new Set([draft.provider, ...draft.backends.map(backend => backend.provider)])
  return [...providers].map(id => props.devices.find(item => item.id === id))
})
const proxyOptions: { label: string; value: 'off' | ProxyProtocol }[] = [
  { label: '关闭', value: 'off' }, { label: 'v1（文本）', value: 'v1' }, { label: 'v2（二进制）', value: 'v2' },
]
const proxyProtocol = computed(() => draft.proxyProtocol !== 'off'
  ? draft.proxyProtocol
  : null)
const proxyChangeDisconnects = computed(() => original?.enabled
  && (original.proxy_protocol ?? null) !== proxyProtocol.value)
const missingFixedListener = computed(() => draft.kind === 'https'
  ? !props.endpoints.https
  : draft.kind === 'http' && legacyWebEntry && draft.listenPort == null
    && !props.endpoints.http && !props.endpoints.https_terminate && !props.endpoints.https_http3)
const healthOptions = computed(() => [
  { label: '不启用', value: 'off' },
  { label: 'TCP 连接', value: 'tcp' },
  ...(draft.kind === 'http' ? [{ label: 'HTTP 请求', value: 'http' }] : []),
])
watch(() => draft.kind, kind => {
  if (kind !== 'http' && draft.healthKind === 'http') draft.healthKind = 'tcp'
})

function configureDomain() {
  if (props.busy) return
  if (JSON.stringify(draft) === initialDraft) {
    emit('domains')
    return
  }
  Modal.confirm({
    title: '前往域名与证书？', content: '当前路由的修改尚未保存。', centered: true,
    okText: '舍弃修改并前往', cancelText: '继续编辑', maskClosable: false, autoFocusButton: 'cancel',
    onOk: () => emit('domains'),
  })
}

function addBackend() {
  if (draft.backends.length >= maxExtraBackends) return
  draft.backends.push({ id: ++nextBackendId, provider: '', target: '' })
}

function backendSettings(primary: PublicBackend): PublicBackend[] | undefined {
  if (!draft.backends.length) return undefined
  const seen = new Set([JSON.stringify([primary.provider, primary.target])])
  return draft.backends.map((backend, index) => {
    const provider = backend.provider
    const target = backend.target.trim()
    if (!provider || !target) throw new Error(`请选择第 ${index + 2} 个后端的提供端并填写目标地址`)
    const key = JSON.stringify([provider, target])
    if (seen.has(key)) throw new Error(`第 ${index + 2} 个后端的提供端和目标与前面的后端重复`)
    seen.add(key)
    return { provider, target }
  })
}

function lines(headers?: Record<string, string>) {
  return Object.entries(headers ?? {}).map(([name, value]) => `${name}: ${value}`).join('\n')
}

function parseHeaders(raw: string, label = '改写头') {
  const result: Record<string, string> = Object.create(null)
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue
    const split = line.indexOf(':')
    if (split <= 0) throw new Error(`${label}每行填写一个名称和值，使用冒号分隔`)
    const name = line.slice(0, split).trim().toLowerCase()
    if (!name || Object.hasOwn(result, name)) throw new Error(`${label}名称不能为空或重复`)
    result[name] = line.slice(split + 1).trim()
  }
  return result
}

function healthSettings(): PublicHealthCheck | null {
  if (draft.healthKind === 'off') return null
  const { healthKind, healthInterval, healthTimeout, healthThreshold } = draft
  if (healthInterval == null || healthTimeout == null || healthThreshold == null
    || ![healthInterval, healthTimeout, healthThreshold].every(Number.isInteger)
    || healthInterval < 1 || healthInterval > 3600
    || healthTimeout < 1 || healthTimeout > 30 || healthTimeout > healthInterval
    || healthThreshold < 1 || healthThreshold > 20) {
    throw new Error('健康检查间隔、超时和失败阈值须在允许范围内，且超时不能超过间隔')
  }
  return {
    kind: healthKind,
    interval_seconds: healthInterval,
    timeout_seconds: healthTimeout,
    failure_threshold: healthThreshold,
    ...(healthKind === 'http' ? {
      path: draft.healthPath.trim() || '/',
      headers: parseHeaders(draft.healthHeaders, '健康检查请求头'),
    } : {}),
  }
}

function save() {
  if (props.busy) return
  validation.value = ''
  const label = draft.label.trim()
  const target = draft.target.trim()
  if (!label || !draft.host || !draft.provider || !target) {
    validation.value = '请填写路由名称、域名、提供端和目标地址'
    return
  }
  const supportsUser = draft.kind !== 'https'
  const username = supportsUser ? draft.username.trim() || undefined : undefined
  const routeUser = supportsUser ? draft.routeUser.trim() || undefined : undefined
  const password = supportsUser && draft.password ? draft.password : undefined
  if ((username && !password && username !== original?.username) || (!username && password)) {
    validation.value = 'Basic 认证需要同时填写用户名和密码'
    return
  }
  try {
    const http = draft.kind === 'http'
    if ((isTcpmux.value || (http && !(legacyWebEntry && draft.listenPort == null))) && !validPort(listenerPort.value)) {
      throw new Error('请选择业务监听端口')
    }
    const listener = {
      ...(http || isTcpmux.value ? { listen_port: listenerPort.value } : {}),
      ...(http && draft.listenPort != null ? { web_tls: draft.webTls, web_http3: draft.webTls && draft.webHttp3 } : {}),
    }
    emit('save', {
      label, target, host: draft.host, provider: draft.provider,
      enabled: draft.enabled, kind: draft.kind, path: http ? draft.path.trim() || '/' : '/',
      username, route_user: routeUser, rewrite_host: http ? draft.rewriteHost.trim() || undefined : undefined,
      ...listener,
      force_https: http && draft.listenPort == null && draft.forceHttps,
      connect_passthrough: draft.kind === 'tcpmux' && draft.passthrough,
      request_headers: http ? parseHeaders(draft.requestHeaders) : {},
      response_headers: http ? parseHeaders(draft.responseHeaders) : {},
      proxy_protocol: proxyProtocol.value ?? undefined,
      relay_protocol: draft.relayProtocol,
      relay_compression: draft.relayCompression,
      health_check: healthSettings(),
      backends: backendSettings({ provider: draft.provider, target }),
    }, password)
  } catch (reason) {
    validation.value = reason instanceof Error ? reason.message : '表单格式有误'
  }
}
</script>

<template>
  <a-modal :open="true" :title="route ? '编辑业务路由' : '新建业务路由'" :width="700"
    :confirm-loading="busy" :mask-closable="false" :closable="!busy" :keyboard="!busy"
    ok-text="保存" cancel-text="取消" @ok="save" @cancel="!busy && emit('close')">
    <a-alert v-if="validation || error" :message="validation || error" type="error" show-icon />
    <a-alert v-if="missingFixedListener"
      message="服务端尚未配置此类业务监听。可以先保存路由。"
      type="info" show-icon />
    <a-form layout="vertical" class="public-route-form" @submit.prevent="save">
      <div class="form-pair">
        <a-form-item label="路由名称" html-for="public-label" required>
          <a-input id="public-label" v-model:value="draft.label" :maxlength="120" />
        </a-form-item>
        <a-form-item label="业务类型" html-for="public-kind">
          <a-select id="public-kind" v-model:value="draft.kind" :options="publicRouteKinds" />
        </a-form-item>
      </div>
      <PublicRouteListenerFields v-if="draft.kind === 'http' || draft.kind === 'tcpmux'" v-model:port="listenerPort"
        v-model:tls="draft.webTls" v-model:http3="draft.webHttp3" :busy="busy" :kind="draft.kind"
        :legacy="draft.kind === 'http' && legacyWebEntry" />
      <a-form-item :label="isTcpmux ? 'CONNECT 目标名称' : '业务域名'" html-for="public-host" required>
        <a-select id="public-host" v-model:value="draft.host" :options="domainOptions" show-search option-filter-prop="label" />
        <template v-if="draft.kind === 'http'" #extra>
          <div class="domain-certificate">
            <span>{{ certificateStatus }}</span>
            <a-button type="link" size="small" :disabled="busy" @click="configureDomain">域名与证书</a-button>
          </div>
        </template>
      </a-form-item>
      <a-form-item v-if="draft.kind === 'http'" label="路径前缀" html-for="public-path">
        <a-input id="public-path" v-model:value="draft.path" placeholder="/" />
      </a-form-item>
      <a-form-item label="目标客户端" html-for="public-provider" required>
        <a-select id="public-provider" v-model:value="draft.provider" :options="providerOptions" show-search option-filter-prop="label" />
      </a-form-item>
      <TargetSocketField id-prefix="public-target" v-model="draft.target" :disabled="busy" />
      <section class="public-backends" aria-labelledby="public-backends-title">
        <div class="public-backends-bar">
          <h2 id="public-backends-title">其他后端</h2>
          <a-button :disabled="busy || draft.backends.length >= maxExtraBackends" @click="addBackend">添加后端</a-button>
        </div>
        <p class="public-backends-help">含主目标最多 8 个后端，共用安全组和健康检查。拨号失败时尝试其他可用后端，已转发的流量不会重放。</p>
        <div v-for="(backend, index) in draft.backends" :key="backend.id" class="public-backend">
          <div class="public-backends-bar">
            <strong>后端 {{ index + 2 }}</strong>
            <a-button type="link" danger :disabled="busy" :aria-label="`移除后端 ${index + 2}`"
              @click="draft.backends.splice(index, 1)">移除</a-button>
          </div>
          <a-form-item label="提供端" :html-for="`public-backend-provider-${backend.id}`" required>
            <a-select :id="`public-backend-provider-${backend.id}`" v-model:value="backend.provider"
              :options="providerOptions" :disabled="busy" show-search option-filter-prop="label" />
          </a-form-item>
          <TargetSocketField :id-prefix="'public-backend-target-' + backend.id" v-model="backend.target" :disabled="busy" />
        </div>
      </section>
      <MappingRelayField id="public-relay-protocol" v-model="draft.relayProtocol" :providers="relayProviders" :disabled="busy" />
      <MappingCompressionField id="public-relay-compression" v-model="draft.relayCompression" :providers="relayProviders" :disabled="busy" />
      <template v-if="draft.kind === 'http'">
        <a-form-item label="转发 Host" html-for="public-rewrite-host">
          <a-input id="public-rewrite-host" v-model:value="draft.rewriteHost" placeholder="留空保留原 Host" />
        </a-form-item>
        <div class="form-pair">
          <a-form-item label="改写请求头" html-for="public-request-headers">
            <a-textarea id="public-request-headers" v-model:value="draft.requestHeaders" :rows="2"
              placeholder="每行一个，填写名称: 值" />
          </a-form-item>
          <a-form-item label="改写响应头" html-for="public-response-headers">
            <a-textarea id="public-response-headers" v-model:value="draft.responseHeaders" :rows="2"
              placeholder="每行一个，填写名称: 值" />
          </a-form-item>
        </div>
        <a-form-item v-if="legacyWebEntry && draft.listenPort == null">
          <Checkbox v-model:checked="draft.forceHttps" :disabled="!endpoints.https_terminate && !draft.forceHttps">
            将 HTTP 重定向到 HTTPS 终止入口
          </Checkbox>
        </a-form-item>
      </template>
      <a-form-item v-if="draft.kind === 'tcpmux'">
        <Checkbox v-model:checked="draft.passthrough">向目标转发 CONNECT 握手</Checkbox>
      </a-form-item>
      <a-form-item label="PROXY 协议" html-for="public-proxy-protocol"
        extra="启用后，提供端会在业务数据前写入接入地址。请确认提供端和目标服务支持所选版本。">
        <a-select id="public-proxy-protocol" v-model:value="draft.proxyProtocol" :options="proxyOptions" />
      </a-form-item>
      <a-alert v-if="proxyChangeDisconnects" type="warning" show-icon message="保存后会断开此路由的现有连接。" />
      <template v-if="draft.kind !== 'https'">
        <a-form-item label="按用户名分流" html-for="public-route-user">
          <a-input id="public-route-user" v-model:value="draft.routeUser" placeholder="留空匹配所有用户" />
        </a-form-item>
        <div class="form-pair">
          <a-form-item label="Basic 认证用户名" html-for="public-user">
            <a-input id="public-user" v-model:value="draft.username" placeholder="留空关闭 Basic 认证" />
          </a-form-item>
          <a-form-item label="Basic 认证密码" html-for="public-password">
            <a-input-password id="public-password" v-model:value="draft.password" autocomplete="new-password"
              :placeholder="route?.requires_password ? '留空保留原密码' : '12–256 字节'" />
          </a-form-item>
        </div>
      </template>
      <a-form-item label="健康检查" html-for="public-health-kind">
        <a-select id="public-health-kind" v-model:value="draft.healthKind" :options="healthOptions" />
      </a-form-item>
      <template v-if="draft.healthKind !== 'off'">
        <div class="form-trio">
          <a-form-item label="检查间隔（秒）" html-for="public-health-interval">
            <a-input-number id="public-health-interval" v-model:value="draft.healthInterval"
              :min="1" :max="3600" :precision="0" />
          </a-form-item>
          <a-form-item label="检查超时（秒）" html-for="public-health-timeout">
            <a-input-number id="public-health-timeout" v-model:value="draft.healthTimeout"
              :min="1" :max="30" :precision="0" />
          </a-form-item>
          <a-form-item label="连续失败阈值" html-for="public-health-threshold">
            <a-input-number id="public-health-threshold" v-model:value="draft.healthThreshold"
              :min="1" :max="20" :precision="0" />
          </a-form-item>
        </div>
        <div v-if="draft.healthKind === 'http'" class="form-pair">
          <a-form-item label="检查路径" html-for="public-health-path">
            <a-input id="public-health-path" v-model:value="draft.healthPath" :maxlength="512" placeholder="/health" />
          </a-form-item>
          <a-form-item label="检查请求头" html-for="public-health-headers">
            <a-textarea id="public-health-headers" v-model:value="draft.healthHeaders" :rows="2"
              placeholder="每行一个，填写名称: 值" />
          </a-form-item>
        </div>
      </template>
      <Checkbox v-model:checked="draft.enabled">启用路由</Checkbox>
    </a-form>
  </a-modal>
</template>

<style scoped>
.public-route-form { margin-top: 12px; }
.domain-certificate { display: flex; align-items: center; flex-wrap: wrap; column-gap: 12px; }
.domain-certificate :deep(.ant-btn) { padding-inline: 0; }
.form-pair { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 12px; }
.form-trio { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.form-trio :deep(.ant-input-number) { width: 100%; }
.public-backends { border: 1px solid var(--console-border); border-radius: 8px; padding: 12px; margin-bottom: 16px; }
.public-backends-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.public-backends h2 { margin: 0; font-size: 15px; }
.public-backends-help { margin: 6px 0 0; color: var(--console-muted); }
.public-backend { margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--console-border); }
.public-backend .ant-form-item { margin-bottom: 0; }
@media (max-width: 560px) { .form-pair, .form-trio { grid-template-columns: minmax(0, 1fr); gap: 0; } }
</style>
