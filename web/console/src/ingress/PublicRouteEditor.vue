<script setup lang="ts">
import { computed, reactive, ref, useId, watch } from 'vue'
import { Checkbox, Modal, Switch } from 'ant-design-vue'
import type { Client, RelayProtocol } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import MappingRelayField from '../operations/MappingRelayField.vue'
import MappingCompressionField from '../operations/MappingCompressionField.vue'
import TargetSocketField from '../target-presets/TargetSocketField.vue'
import { validPort } from '../operations/mapping-editor/mapping-target'
import HttpHeaderRules from '../operations/mapping-editor/HttpHeaderRules.vue'
import { validateHeaderRules } from '../operations/mapping-editor/http-header-rules'
import PublicRouteListenerFields from './route/PublicRouteListenerFields.vue'
import PublicRouteAuthentication from './route/PublicRouteAuthentication.vue'
import { headerLines, healthDraftKey, healthSettings, validBasicUsername, validRoutePath } from './route/route-form'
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
const primaryTarget = ref<InstanceType<typeof TargetSocketField>>()
const backendTargets = new Map<number, InstanceType<typeof TargetSocketField>>()
const maxExtraBackends = 7
let nextBackendId = 0
const draft = reactive({
  label: original?.label ?? '', host: original?.host ?? props.domains[0]?.host ?? '',
  provider: original?.provider ?? '', target: original?.target ?? '',
  backends: (original?.backends ?? []).map(backend => ({ ...backend, id: ++nextBackendId })),
  kind: original?.kind ?? 'http', enabled: original?.enabled ?? true,
  listenPort: original?.kind === 'http' ? original.listen_port : undefined,
  tcpmuxPort: original?.kind === 'tcpmux' ? original.listen_port : undefined,
  webTls: original?.web_tls ?? false, webHttp3: original?.web_http3 ?? false,
  redirectHttps: original?.force_https ?? false,
  path: original?.path ?? '/', username: original?.username ?? '', routeUser: original?.route_user ?? '',
  password: '',
  passthrough: original?.connect_passthrough ?? false,
  forwardSourceAddress: original?.proxy_protocol === 'v2',
  relayProtocol: original?.relay_protocol ?? undefined as RelayProtocol | undefined,
  relayCompression: original?.relay_compression ?? undefined as boolean | undefined,
  requestHeaders: (original?.request_header_rules ?? []).map(rule => ({ ...rule })),
  responseHeaders: (original?.response_header_rules ?? []).map(rule => ({ ...rule })),
  healthKind: original?.health_check?.kind ?? 'off' as 'off' | PublicHealthCheck['kind'],
  healthInterval: original?.health_check?.interval_seconds ?? 10 as number | null,
  healthTimeout: original?.health_check?.timeout_seconds ?? 3 as number | null,
  healthThreshold: original?.health_check?.failure_threshold ?? 3 as number | null,
  healthPath: original?.health_check?.path ?? '/',
  healthHeaders: headerLines(original?.health_check?.headers),
})
const validation = ref('')
const errorSummary = ref<HTMLElement>()
const formId = 'public-route-form-' + useId()
const formError = computed(() => validation.value || props.error)
watch(formError, message => {
  if (message) errorSummary.value?.focus()
}, { flush: 'post' })
const isTcpmux = computed(() => draft.kind === 'tcpmux')
const kindHelp = computed(() => ({
  http: '网关处理 HTTP、WebSocket 和 HTTPS/WSS 握手，可按路径匹配并设置请求头。',
  https: '网关按 TLS 握手中的域名选择目标。目标服务提供证书并处理 TLS。',
  tcpmux: '同一 TCP 端口可承载多条路由，网关按 HTTP CONNECT 的目标名称分流。',
})[draft.kind])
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
const proxyChangeDisconnects = computed(() => original?.enabled
  && (original.proxy_protocol === 'v2') !== draft.forwardSourceAddress)
const missingHttpsListener = computed(() => draft.kind === 'https' && !props.endpoints.https)
const healthOptions = computed(() => [
  { label: '不启用', value: 'off' },
  { label: 'TCP 连接', value: 'tcp' },
  ...(draft.kind === 'http' ? [{ label: 'HTTP 请求', value: 'http' }] : []),
])
watch(() => draft.kind, kind => {
  if (kind !== 'http' && draft.healthKind === 'http') draft.healthKind = 'tcp'
})

function headerDraft(rules: typeof draft.requestHeaders) {
  return rules.map(({ name, source, value }) => ({
    name: name.trim().toLowerCase(), source,
    value: source === 'fixed' ? value ?? '' : source === 'request_header' ? value?.trim().toLowerCase() : undefined,
  }))
}

function draftKey() {
  const http = draft.kind === 'http'
  const supportsUser = draft.kind !== 'https'
  return JSON.stringify({
    label: draft.label.trim(), host: draft.host, provider: draft.provider, target: draft.target,
    backends: draft.backends.map(({ provider, target }) => [provider, target]), enabled: draft.enabled, kind: draft.kind,
    port: supportsUser ? listenerPort.value : undefined,
    webTls: http && draft.webTls, webHttp3: http && draft.webTls && draft.webHttp3,
    redirectHttps: http && draft.webTls && draft.redirectHttps,
    path: http ? draft.path.trim() || '/' : '/',
    credentials: supportsUser ? [draft.username.trim(), draft.routeUser.trim(), draft.password] : undefined,
    passthrough: isTcpmux.value && draft.passthrough, forwardSourceAddress: draft.forwardSourceAddress,
    relayProtocol: draft.relayProtocol, relayCompression: draft.relayCompression,
    requestHeaders: http ? headerDraft(draft.requestHeaders) : [], responseHeaders: http ? headerDraft(draft.responseHeaders) : [],
    health: healthDraftKey(draft),
  })
}

const initialDraft = draftKey()
const dirty = computed(() => draftKey() !== initialDraft || Boolean(primaryTarget.value?.hasIncompleteTarget()))

function configureDomain() {
  if (props.busy) return
  if (!dirty.value) {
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
    if (!provider) throw new Error(`请选择第 ${index + 2} 个后端的目标客户端`)
    let target: string
    try {
      target = backendTargets.get(backend.id)?.validate() ?? backend.target
    } catch (reason) {
      throw new Error(`第 ${index + 2} 个后端：${reason instanceof Error ? reason.message : '请检查目的地址和端口'}`)
    }
    const key = JSON.stringify([provider, target])
    if (seen.has(key)) throw new Error(`第 ${index + 2} 个后端的提供端和目标与前面的后端重复`)
    seen.add(key)
    return { provider, target }
  })
}

function save() {
  if (props.busy) return
  validation.value = ''
  const label = draft.label.trim()
  const supportsUser = draft.kind !== 'https'
  const username = supportsUser ? draft.username.trim() || undefined : undefined
  const routeUser = supportsUser ? draft.routeUser.trim() || undefined : undefined
  const password = supportsUser && draft.password ? draft.password : undefined
  try {
    const http = draft.kind === 'http'
    const path = http ? draft.path.trim() || '/' : '/'
    if (!label) throw new Error('请输入路由名称')
    if (new TextEncoder().encode(label).length > 120 || /\p{Cc}/u.test(label)) {
      throw new Error('路由名称最多 120 字节，请删除控制字符')
    }
    if (!draft.host) throw new Error(isTcpmux.value ? '请选择 CONNECT 目标名称' : '请选择业务域名')
    if ((http || isTcpmux.value) && !validPort(listenerPort.value)) {
      throw new Error('请选择业务监听端口')
    }
    if (!draft.provider) throw new Error('请选择目标客户端')
    const target = primaryTarget.value?.validate() ?? draft.target
    if (!validRoutePath(path)) throw new Error('请输入以 / 开头的路径前缀，例如 /service，或留空使用 /')
    if (username && !validBasicUsername(username)) throw new Error('Basic 认证用户名最多 128 字节，请删除冒号和控制字符')
    if (routeUser && !validBasicUsername(routeUser)) throw new Error('匹配的 Basic 用户名最多 128 字节，请删除冒号和控制字符')
    if (password && !username) throw new Error('请输入 Basic 认证用户名')
    if (username && !password && (username !== original?.username || !props.route?.requires_password))
      throw new Error('请输入 Basic 认证密码')
    if (password) {
      const length = new TextEncoder().encode(password).length
      if (length < 12 || length > 256) throw new Error('请输入 12 至 256 字节的 Basic 认证密码')
    }
    if (routeUser && username && routeUser !== username) throw new Error('请让匹配的 Basic 用户名与认证用户名一致')
    const listener = {
      ...(http || isTcpmux.value ? { listen_port: listenerPort.value } : {}),
      ...(http ? {
        web_tls: draft.webTls,
        web_http3: draft.webTls && draft.webHttp3,
        force_https: draft.webTls && draft.redirectHttps,
      } : {}),
    }
    emit('save', {
      label, target, host: draft.host, provider: draft.provider,
      enabled: draft.enabled, kind: draft.kind, path,
      username, route_user: routeUser,
      ...listener,
      connect_passthrough: draft.kind === 'tcpmux' && draft.passthrough,
      request_header_rules: http ? validateHeaderRules(draft.requestHeaders) : [],
      response_header_rules: http ? validateHeaderRules(draft.responseHeaders) : [],
      proxy_protocol: draft.forwardSourceAddress ? 'v2' : null,
      relay_protocol: draft.relayProtocol,
      relay_compression: draft.relayCompression,
      health_check: healthSettings(draft),
      backends: backendSettings({ provider: draft.provider, target }),
    }, password)
  } catch (reason) {
    validation.value = reason instanceof Error ? reason.message : '表单格式有误'
  }
}
</script>

<template>
  <BusinessDrawer :title="route ? '编辑业务路由' : '新建业务路由'" :busy="busy" :dirty="dirty" @close="emit('close')">
    <div v-if="formError" ref="errorSummary" class="route-error" tabindex="-1">
      <a-alert :message="formError" type="error" show-icon />
    </div>
    <a-alert v-if="missingHttpsListener"
      message="请在服务端配置 HTTPS 透传监听后保存路由。"
      type="warning" show-icon />
    <a-form :id="formId" :model="draft" layout="vertical" class="public-route-form" :disabled="busy" @finish="save">
      <div class="form-pair">
        <a-form-item label="路由名称" html-for="public-label" required>
          <a-input id="public-label" v-model:value="draft.label" :maxlength="120" />
        </a-form-item>
        <a-form-item label="业务类型" html-for="public-kind" :extra="kindHelp" required>
          <a-select id="public-kind" v-model:value="draft.kind" :options="publicRouteKinds" />
        </a-form-item>
      </div>
      <PublicRouteListenerFields v-if="draft.kind === 'http' || draft.kind === 'tcpmux'" v-model:port="listenerPort"
        v-model:tls="draft.webTls" v-model:http3="draft.webHttp3" v-model:redirect="draft.redirectHttps"
        :busy="busy" :kind="draft.kind" />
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
        <a-input id="public-path" v-model:value="draft.path" placeholder="留空使用 /" :maxlength="128" />
      </a-form-item>
      <a-form-item label="目标客户端" html-for="public-provider" required>
        <a-select id="public-provider" v-model:value="draft.provider" :options="providerOptions" show-search option-filter-prop="label" />
      </a-form-item>
      <TargetSocketField ref="primaryTarget" id-prefix="public-target" v-model="draft.target" ip-only :disabled="busy" />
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
          <TargetSocketField :ref="field => {
            if (field) backendTargets.set(backend.id, field as InstanceType<typeof TargetSocketField>)
            else backendTargets.delete(backend.id)
          }" :id-prefix="'public-backend-target-' + backend.id" v-model="backend.target" ip-only :disabled="busy" />
        </div>
      </section>
      <MappingRelayField id="public-relay-protocol" v-model="draft.relayProtocol" :providers="relayProviders" :disabled="busy"
        @provider="draft.provider = $event" />
      <MappingCompressionField id="public-relay-compression" v-model="draft.relayCompression" :providers="relayProviders" :disabled="busy" />
      <template v-if="draft.kind === 'http'">
        <HttpHeaderRules v-model="draft.requestHeaders" title="转发请求头" original-request :disabled="busy" />
        <HttpHeaderRules v-model="draft.responseHeaders" title="转发响应头" original-request :disabled="busy" />
      </template>
      <a-form-item v-if="draft.kind === 'tcpmux'">
        <Checkbox v-model:checked="draft.passthrough">向目标转发 CONNECT 握手</Checkbox>
      </a-form-item>
      <a-form-item label="转发来源地址" html-for="public-forward-source-address"
        extra="开启后通过 HAProxy PROXY v2 协议传递原始来源 IP 和端口。目标服务不支持时请关闭。">
        <Switch id="public-forward-source-address" v-model:checked="draft.forwardSourceAddress" :disabled="busy" />
      </a-form-item>
      <a-alert v-if="proxyChangeDisconnects" type="warning" show-icon message="保存后会断开此路由的现有连接。" />
      <PublicRouteAuthentication v-if="draft.kind !== 'https'" v-model:route-user="draft.routeUser"
        v-model:username="draft.username" v-model:password="draft.password" :tcpmux="isTcpmux"
        :requires-password="route?.requires_password && draft.username.trim() === original?.username" />
      <a-form-item label="健康检查" html-for="public-health-kind">
        <a-select id="public-health-kind" v-model:value="draft.healthKind" :options="healthOptions" />
      </a-form-item>
      <template v-if="draft.healthKind !== 'off'">
        <div class="form-trio">
          <a-form-item label="检查间隔（秒）" html-for="public-health-interval" required>
            <a-input-number id="public-health-interval" v-model:value="draft.healthInterval"
              :min="1" :max="3600" :precision="0" />
          </a-form-item>
          <a-form-item label="检查超时（秒）" html-for="public-health-timeout" required>
            <a-input-number id="public-health-timeout" v-model:value="draft.healthTimeout"
              :min="1" :max="30" :precision="0" />
          </a-form-item>
          <a-form-item label="连续失败阈值" html-for="public-health-threshold" required>
            <a-input-number id="public-health-threshold" v-model:value="draft.healthThreshold"
              :min="1" :max="20" :precision="0" />
          </a-form-item>
        </div>
        <div v-if="draft.healthKind === 'http'" class="form-pair">
          <a-form-item label="检查路径" html-for="public-health-path">
            <a-input id="public-health-path" v-model:value="draft.healthPath" :maxlength="512" placeholder="留空使用 /" />
          </a-form-item>
          <a-form-item label="检查请求头" html-for="public-health-headers">
            <a-textarea id="public-health-headers" v-model:value="draft.healthHeaders" :rows="2"
              placeholder="每行一个，填写名称: 值" />
          </a-form-item>
        </div>
      </template>
      <Checkbox v-model:checked="draft.enabled">启用路由</Checkbox>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" html-type="submit" :form="formId" :loading="busy">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.route-error + :is(.ant-alert, .ant-form) { margin-block-start: 16px; }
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
