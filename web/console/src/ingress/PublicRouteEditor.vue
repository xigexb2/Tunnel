<script setup lang="ts">
import { computed, reactive, ref, useId, watch } from 'vue'
import { Checkbox, CheckboxGroup, Modal, Switch } from 'ant-design-vue'
import type { Client } from '../api'
import type { EndpointNode } from '../endpoints/api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import MappingRelayField from '../operations/MappingRelayField.vue'
import MappingCompressionField from '../operations/MappingCompressionField.vue'
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from '../operations/server-provider'
import PublicTargetField from './route/PublicTargetField.vue'
import { publicWebEndpoints, websocketOnly } from './route/web-target'
import { validPort } from '../operations/mapping-editor/mapping-target'
import HttpHeaderRules from '../operations/mapping-editor/HttpHeaderRules.vue'
import { validateHeaderRules } from '../operations/mapping-editor/http-header-rules'
import PublicRouteListenerFields from './route/PublicRouteListenerFields.vue'
import PublicRouteAuthentication from './route/PublicRouteAuthentication.vue'
import { validBasicUsername, validRoutePath } from './route/route-form'
import HealthCheckEditor from './health/HealthCheckEditor.vue'
import { healthSettings } from './health/check'
import { createRouteDraft, draftKey } from './route/public-route-draft'
import { domainCertificate, endpointOptionsFor, useEndpointRoute } from './route/endpoint-route'
import { importRoute } from './route/public-route-import'
import type { NginxCandidate } from './nginx'
import NginxImport from './nginx/NginxImport.vue'
import RouteConfigExport from './nginx/RouteConfigExport.vue'
import WebProxyEditor from './nginx/WebProxyEditor.vue'
import type { PublicBackend, PublicDomain, PublicRoute, PublicRouteConfig } from './public-api'

const props = defineProps<{
  route?: PublicRoute
  domains: PublicDomain[]
  devices: Client[]
  endpointNodes: EndpointNode[]
  endpointError: string
  busy: boolean
  error: string
}>()
const emit = defineEmits<{
  close: []
  domains: []
  save: [config: PublicRouteConfig, password?: string]
}>()
const original = props.route?.config
const primaryTarget = ref<InstanceType<typeof PublicTargetField>>()
const backendTargets = new Map<number, InstanceType<typeof PublicTargetField>>()
const maxExtraBackends = 7
const draft = reactive(createRouteDraft(props.domains[0]?.host ?? '', original))
const { atEndpoint, protocol, choices, choice, kindHelp, showCertificate, conflict, validateEndpoint } = useEndpointRoute(draft)
const endpointOptions = computed(() => endpointOptionsFor(props.endpointNodes, draft.ingressEndpoints))
// 下拉框使用字符串，提交时保留继承、开启、关闭三种状态。
const wafMode = computed({
  get: () => draft.wafEnabled == null ? 'inherit' : draft.wafEnabled ? 'enabled' : 'disabled',
  set: (value: string) => { draft.wafEnabled = value === 'inherit' ? null : value === 'enabled' },
})
if (!original && !props.devices.length) draft.provider = SERVER_PROVIDER
let nextBackendId = draft.backends.length
const importRevision = ref(0)
const imported = ref('')
const exported = ref<PublicRouteConfig>()
const webProxyEditor = ref<InstanceType<typeof WebProxyEditor>>()
const secureUpstream = computed(() => [draft.target, ...draft.backends.map(row => row.target)]
  .some(target => /^(https|wss):\/\//i.test(target.trim())))
const validation = ref('')
const errorSummary = ref<HTMLElement>()
const formId = 'public-route-form-' + useId()
const formError = computed(() => validation.value || props.error)
watch(formError, message => {
  if (message) errorSummary.value?.focus()
}, { flush: 'post' })
const isTcpmux = computed(() => choice.value === 'tcpmux')
const listenerFields = ref<InstanceType<typeof PublicRouteListenerFields>>()
const hostRule = computed(() => draft.requestHeaders.some(rule => rule.name.trim().toLowerCase() === 'host'))
const endpoints = computed(() => publicWebEndpoints(draft.host, draft.listenPort, draft.path, draft.webTls, draft.target))
const domainOptions = computed(() => props.domains.map(({ host }) => ({ label: host, value: host })))
const certificate = computed(() => domainCertificate(props.domains, draft.host))
const expires = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium' })
const certificateStatus = computed(() => {
  const expiry = certificate.value?.expires_at
  if (!expiry) return '此域名未上传证书'
  if (expiry * 1000 <= Date.now()) return '此域名的证书已过期'
  return `证书有效期至 ${expires.format(expiry * 1000)}`
})
const endpointIds = computed(() => new Set(props.endpointNodes.map(node => node.id)))
const clients = computed(() => props.devices.filter(item => item.id !== SERVER_PROVIDER && !endpointIds.value.has(item.id)).map(item => ({
  label: `${item.label}（${item.online ? '在线' : '离线'}）`, value: item.id,
})))
const providerOptions = computed(() => atEndpoint.value ? clients.value : [{ label: SERVER_PROVIDER_LABEL, value: SERVER_PROVIDER }, ...clients.value])
const direct = computed(() => draft.provider === SERVER_PROVIDER)
watch(direct, enabled => {
  if (!enabled) for (const backend of draft.backends) {
    if (backend.provider === SERVER_PROVIDER) backend.provider = ''
  }
})
const relayProviders = computed(() => {
  const providers = new Set([draft.provider, ...(atEndpoint.value ? [] : draft.backends.map(backend => backend.provider))])
  return [...providers].map(id => props.devices.find(item => item.id === id))
})
const proxyChangeDisconnects = computed(() => original?.enabled
  && (original.proxy_protocol === 'v2') !== draft.forwardSourceAddress)
const initialDraft = draftKey(draft)
const dirty = computed(() => draftKey(draft) !== initialDraft || Boolean(primaryTarget.value?.hasIncompleteTarget())
  || draft.backends.some(item => backendTargets.get(item.id)?.hasIncompleteTarget()))

function configureDomain() {
  if (props.busy) return
  if (!dirty.value) {
    emit('domains')
    return
  }
  Modal.confirm({
    title: '前往域名管理？', content: '当前路由的修改尚未保存。', centered: true,
    okText: '舍弃修改并前往', cancelText: '继续编辑', maskClosable: false, autoFocusButton: 'cancel',
    onOk: () => emit('domains'),
  })
}

function addBackend() {
  if (draft.backends.length >= maxExtraBackends) return
  draft.backends.push({ id: ++nextBackendId, provider: '', target: '' })
}

function applyNginx(candidate: NginxCandidate) {
  if (props.busy) return
  importRoute(candidate, {
    draft, domains: props.domains, devices: props.devices, confirm: !!original || dirty.value,
    onApplied(message) {
      validation.value = ''
      imported.value = message
      nextBackendId = draft.backends.length
      importRevision.value += 1
    },
  })
}

function backendSettings(primary: PublicBackend): PublicBackend[] | undefined {
  if (!draft.backends.length) return undefined
  const seen = new Set([JSON.stringify([primary.provider, primary.target])])
  return draft.backends.map((backend, index) => {
    const provider = direct.value ? SERVER_PROVIDER : backend.provider
    if (!provider || (!direct.value && provider === SERVER_PROVIDER)) throw new Error(`请选择第 ${index + 2} 个后端的目标客户端`)
    let target: string
    try {
      target = backendTargets.get(backend.id)?.validate() ?? backend.target
    } catch (reason) {
      throw new Error(`第 ${index + 2} 个后端：${reason instanceof Error ? reason.message : '请检查目的地址和端口'}`)
    }
    if (draft.kind === 'http' && websocketOnly(target) !== websocketOnly(primary.target)) {
      throw new Error('同一路由的后端须全部使用 WS/WSS，或全部使用 HTTP/HTTPS 和普通地址')
    }
    const key = JSON.stringify([provider, target])
    if (seen.has(key)) throw new Error(`第 ${index + 2} 个后端的提供端和目标与前面的后端重复`)
    seen.add(key)
    return { provider, target }
  })
}

function submit(preview = false) {
  if (props.busy) return
  validation.value = ''
  const label = draft.label.trim()
  const supportsUser = !atEndpoint.value && draft.kind !== 'https'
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
    if (draft.ingressEndpoints.some(id => !/^[A-Za-z0-9_-]{1,36}$/.test(id))) throw new Error('入口端点编号只能包含字母、数字、短横线或下划线')
    if (!validPort(draft.listenPort)) throw new Error('请选择业务监听端口')
    if (draft.enabled && !preview) listenerFields.value?.validate()
    if (!draft.provider) throw new Error(atEndpoint.value ? '请选择目标客户端' : '请选择服务器直连或目标客户端')
    const target = primaryTarget.value?.validate() ?? draft.target
    validateEndpoint(target)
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
      listen_port: draft.listenPort,
      ...(http ? {
        web_tls: draft.webTls,
        web_http3: draft.webTls && draft.webHttp3,
        force_https: !atEndpoint.value && draft.webTls && draft.redirectHttps,
      } : {}),
    }
    const config: PublicRouteConfig = {
      label, target, host: draft.host, provider: draft.provider,
      enabled: draft.enabled, kind: draft.kind, path,
      ingress_endpoints: draft.ingressEndpoints.slice(),
      endpoint_protocol: protocol.value,
      username, route_user: routeUser,
      ...listener,
      connect_passthrough: isTcpmux.value && draft.passthrough,
      request_header_rules: http && !atEndpoint.value ? validateHeaderRules(draft.requestHeaders) : [],
      response_header_rules: http && !atEndpoint.value ? validateHeaderRules(draft.responseHeaders) : [],
      waf_enabled: http ? draft.wafEnabled : undefined,
      web_proxy: http && !atEndpoint.value ? webProxyEditor.value?.validate() : undefined,
      proxy_protocol: !atEndpoint.value && draft.forwardSourceAddress ? 'v2' : null,
      relay_protocol: direct.value ? undefined : draft.relayProtocol,
      relay_compression: direct.value ? undefined : draft.relayCompression,
      health_check: atEndpoint.value ? null : healthSettings(draft.health),
      backends: atEndpoint.value ? undefined : backendSettings({ provider: draft.provider, target }),
    }
    if (preview) exported.value = config
    else emit('save', config, password)
  } catch (reason) {
    validation.value = reason instanceof Error ? reason.message : '表单格式有误'
  }
}
</script>

<template>
  <BusinessDrawer :title="route ? '编辑业务路由' : '新建业务路由'" :busy="busy" :dirty="dirty" @close="emit('close')">
    <NginxImport v-if="draft.kind === 'http' && !atEndpoint" :disabled="busy" @apply="applyNginx" />
    <a-alert v-if="imported" type="info" show-icon closable :message="imported" @close="imported = ''" />
    <div v-if="formError" ref="errorSummary" class="route-error" tabindex="-1">
      <a-alert :message="formError" type="error" show-icon />
    </div>
    <a-alert v-if="endpointError || conflict" type="warning" show-icon :message="endpointError || conflict" />
    <a-form :key="importRevision" :id="formId" :model="draft" layout="vertical" class="public-route-form" :disabled="busy" @finish="submit()">
      <a-form-item label="公网入口节点" html-for="public-ingress-endpoint" extra="留空使用服务端。勾选多个端点后，只能选择所有端点都获授权的端口。">
        <CheckboxGroup id="public-ingress-endpoint" v-model:value="draft.ingressEndpoints" class="endpoint-check-list"
          :options="endpointOptions" :disabled="busy || !!endpointError" />
        <span v-if="!endpointOptions.length && !endpointError" class="endpoint-check-empty">暂无已启用端点，当前业务将由服务端承载入口。</span>
      </a-form-item>
      <div class="form-pair">
        <a-form-item label="路由名称" html-for="public-label" required>
          <a-input id="public-label" v-model:value="draft.label" :maxlength="120" />
        </a-form-item>
        <a-form-item label="业务类型" html-for="public-kind" :extra="kindHelp" required>
          <a-select id="public-kind" v-model:value="choice" :options="choices" />
        </a-form-item>
      </div>
      <PublicRouteListenerFields ref="listenerFields" v-model:port="draft.listenPort"
        v-model:tls="draft.webTls" v-model:http3="draft.webHttp3" v-model:redirect="draft.redirectHttps"
        :busy="busy" :kind="draft.kind" :endpoint-ids="draft.ingressEndpoints" :protocol="protocol" :route-id="route?.id" />
      <a-form-item :label="isTcpmux ? 'CONNECT 目标名称' : '业务域名'" html-for="public-host" required>
        <a-select id="public-host" v-model:value="draft.host" :options="domainOptions" show-search option-filter-prop="label" />
        <template v-if="showCertificate" #extra>
          <div class="domain-certificate">
            <span>{{ certificateStatus }}</span>
            <a-button type="link" size="small" :disabled="busy" @click="configureDomain">域名管理</a-button>
          </div>
        </template>
      </a-form-item>
      <a-form-item v-if="draft.kind === 'http'" label="路径前缀" html-for="public-path">
        <a-input id="public-path" v-model:value="draft.path" placeholder="留空使用 /" :maxlength="128" />
        <template v-if="endpoints.length" #extra>
          <div class="entry-preview">
            <span>外部访问</span>
            <code v-for="endpoint in endpoints" :key="endpoint">{{ endpoint }}</code>
          </div>
        </template>
      </a-form-item>
      <a-form-item label="提供端" html-for="public-provider" required
        :extra="direct ? '服务器直接连接全部上游，无需安装客户端。127.0.0.1 指向服务器自身。' : undefined">
        <a-select id="public-provider" v-model:value="draft.provider" :options="providerOptions" show-search option-filter-prop="label"
          :placeholder="atEndpoint ? '选择目标客户端' : '选择服务器直连或客户端'" />
      </a-form-item>
      <PublicTargetField ref="primaryTarget" id-prefix="public-target" v-model="draft.target" :web="draft.kind === 'http'"
        :path="draft.path" :host-rule="hostRule" :proxy="draft.webProxy" :disabled="busy" :endpoint="atEndpoint" />
      <section v-if="!atEndpoint" class="public-backends" aria-labelledby="public-backends-title">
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
          <a-form-item v-if="!direct" label="目标客户端" :html-for="`public-backend-provider-${backend.id}`" required>
            <a-select :id="`public-backend-provider-${backend.id}`" v-model:value="backend.provider"
              :options="clients" :disabled="busy" show-search option-filter-prop="label" />
          </a-form-item>
          <PublicTargetField :ref="field => {
            if (field) backendTargets.set(backend.id, field as InstanceType<typeof PublicTargetField>)
            else backendTargets.delete(backend.id)
          }" :id-prefix="'public-backend-target-' + backend.id" v-model="backend.target" :web="draft.kind === 'http'"
            :path="draft.path" :host-rule="hostRule" :proxy="draft.webProxy" :disabled="busy" />
        </div>
      </section>
      <template v-if="!direct">
        <MappingRelayField id="public-relay-protocol" v-model="draft.relayProtocol" :providers="relayProviders" :disabled="busy"
          @provider="draft.provider = $event" />
        <MappingCompressionField id="public-relay-compression" v-model="draft.relayCompression" :providers="relayProviders" :disabled="busy" />
      </template>
      <template v-if="draft.kind === 'http'">
        <a-form-item label="WAF 防护" extra="默认继承所属客户端开关。启用后，端点入口还会应用该端点已启用的 WAF 规则。">
          <a-select v-model:value="wafMode" aria-label="WAF 防护" :disabled="busy" :options="[
            { label: '继承客户端', value: 'inherit' },
            { label: '开启', value: 'enabled' },
            { label: '关闭', value: 'disabled' },
          ]" />
        </a-form-item>
      </template>
      <template v-if="draft.kind === 'http' && !atEndpoint">
        <WebProxyEditor ref="webProxyEditor" v-model="draft.webProxy" :https="secureUpstream" :disabled="busy" />
        <HttpHeaderRules v-model="draft.requestHeaders" title="转发请求头" original-request :disabled="busy" />
        <HttpHeaderRules v-model="draft.responseHeaders" title="转发响应头" original-request :disabled="busy" />
      </template>
      <a-form-item v-if="isTcpmux">
        <Checkbox v-model:checked="draft.passthrough">向目标转发 CONNECT 握手</Checkbox>
      </a-form-item>
      <a-form-item v-if="!atEndpoint" label="转发来源地址" html-for="public-forward-source-address"
        extra="开启后通过 HAProxy PROXY v2 协议传递原始来源 IP 和端口。目标服务不支持时请关闭。">
        <Switch id="public-forward-source-address" v-model:checked="draft.forwardSourceAddress" :disabled="busy" />
      </a-form-item>
      <a-alert v-if="proxyChangeDisconnects" type="warning" show-icon message="保存后会断开此路由的现有连接。" />
      <PublicRouteAuthentication v-if="!atEndpoint && draft.kind !== 'https'" v-model:route-user="draft.routeUser"
        v-model:username="draft.username" v-model:password="draft.password" :tcpmux="isTcpmux"
        :requires-password="route?.requires_password && draft.username.trim() === original?.username" />
      <HealthCheckEditor v-if="!atEndpoint" v-model="draft.health" transport="tcp" id-prefix="public-health" :disabled="busy" />
      <Checkbox v-model:checked="draft.enabled">启用路由</Checkbox>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button v-if="draft.kind === 'http'" :disabled="busy" @click="submit(true)">导出配置</a-button>
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" html-type="submit" :form="formId" :loading="busy">保存</a-button>
    </template>
  </BusinessDrawer>
  <RouteConfigExport v-if="exported" :config="exported" @close="exported = undefined" />
</template>

<style scoped>
:is(.route-error, .ant-alert) + :is(.route-error, .ant-form) { margin-block-start: 16px; }
.domain-certificate { display: flex; align-items: center; flex-wrap: wrap; column-gap: 12px; }
.domain-certificate :deep(.ant-btn) { padding-inline: 0; }
.entry-preview { display: flex; flex-wrap: wrap; gap: 0 12px; overflow-wrap: anywhere; }
.form-pair { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 12px; }
.public-backends { border: 1px solid var(--console-border); border-radius: 8px; padding: 12px; margin-bottom: 16px; }
.public-backends-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.public-backends h2 { margin: 0; font-size: 15px; }
.public-backends-help { margin: 6px 0 0; color: var(--console-muted); }
.endpoint-check-list { display: flex; flex-wrap: wrap; gap: 8px 16px; padding: 8px 0 2px; }
.endpoint-check-list :deep(.ant-checkbox-wrapper) { margin-inline-start: 0; overflow-wrap: anywhere; }
.endpoint-check-empty { display: block; color: var(--console-muted); font-size: 12px; line-height: 1.5; }
.public-backend { margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--console-border); }
.public-backend .ant-form-item { margin-bottom: 0; }
@media (max-width: 560px) { .form-pair { grid-template-columns: minmax(0, 1fr); gap: 0; } }
</style>
