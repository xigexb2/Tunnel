<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { Checkbox } from 'ant-design-vue'
import type { Device } from '../api'
import type { PublicEndpoints, PublicKind, PublicRoute, PublicRouteConfig } from './public-api'

const props = defineProps<{
  route?: PublicRoute
  domains: string[]
  devices: Device[]
  endpoints: PublicEndpoints
  busy: boolean
  error: string
}>()
const emit = defineEmits<{
  close: []
  save: [config: PublicRouteConfig, password?: string]
}>()
const original = props.route?.config
const draft = reactive({
  label: original?.label ?? '', host: original?.host ?? props.domains[0] ?? '',
  provider: original?.provider ?? '', target: original?.target ?? '',
  kind: original?.kind ?? 'http', enabled: original?.enabled ?? true,
  path: original?.path ?? '/', username: original?.username ?? '', routeUser: original?.route_user ?? '',
  rewriteHost: original?.rewrite_host ?? '', password: '',
  forceHttps: original?.force_https ?? false, passthrough: original?.connect_passthrough ?? false,
  requestHeaders: lines(original?.request_headers), responseHeaders: lines(original?.response_headers),
})
const validation = ref('')
const domainOptions = computed(() => props.domains.map(host => ({ label: host, value: host })))
const providerOptions = computed(() => props.devices.filter(item => item.role === 'provider').map(item => ({
  label: `${item.label}（${item.online ? '在线' : '离线'}）`, value: item.id,
})))
const protocols: { label: string; value: PublicKind }[] = [
  { label: 'HTTP', value: 'http' }, { label: 'HTTPS 透传', value: 'https' }, { label: 'TCPMUX', value: 'tcpmux' },
]
const hasListener = computed(() => Boolean(props.endpoints[draft.kind]
  || (draft.kind === 'http' && props.endpoints.https_terminate)))

function lines(headers?: Record<string, string>) {
  return Object.entries(headers ?? {}).map(([name, value]) => `${name}: ${value}`).join('\n')
}

function parseHeaders(raw: string) {
  const result: Record<string, string> = Object.create(null)
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue
    const split = line.indexOf(':')
    if (split <= 0) throw new Error('改写头每行填写一个名称和值，使用冒号分隔')
    const name = line.slice(0, split).trim().toLowerCase()
    if (!name || Object.hasOwn(result, name)) throw new Error('改写头名称不能为空或重复')
    result[name] = line.slice(split + 1).trim()
  }
  return result
}

function save() {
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
    emit('save', {
      label, target, host: draft.host, provider: draft.provider,
      enabled: draft.enabled, kind: draft.kind, path: http ? draft.path.trim() || '/' : '/',
      username, route_user: routeUser, rewrite_host: http ? draft.rewriteHost.trim() || undefined : undefined,
      force_https: http && draft.forceHttps, connect_passthrough: draft.kind === 'tcpmux' && draft.passthrough,
      request_headers: http ? parseHeaders(draft.requestHeaders) : {},
      response_headers: http ? parseHeaders(draft.responseHeaders) : {},
    }, password)
  } catch (reason) {
    validation.value = reason instanceof Error ? reason.message : '表单格式有误'
  }
}
</script>

<template>
  <a-modal :open="true" :title="route ? '编辑公网路由' : '新建公网路由'" :width="700"
    :confirm-loading="busy" :mask-closable="false" :closable="!busy" :keyboard="!busy"
    ok-text="保存" cancel-text="取消" @ok="save" @cancel="!busy && emit('close')">
    <a-alert v-if="validation || error" :message="validation || error" type="error" show-icon />
    <a-alert v-if="!hasListener" message="服务端暂未开启此业务监听，路由可先保存为配置。"
      type="info" show-icon />
    <a-form layout="vertical" class="public-route-form" @submit.prevent="save">
      <div class="form-pair">
        <a-form-item label="路由名称" html-for="public-label" required>
          <a-input id="public-label" v-model:value="draft.label" :maxlength="120" />
        </a-form-item>
        <a-form-item label="业务类型" html-for="public-kind">
          <a-select id="public-kind" v-model:value="draft.kind" :options="protocols" />
        </a-form-item>
      </div>
      <a-form-item label="公网域名" html-for="public-host" required>
        <a-select id="public-host" v-model:value="draft.host" :options="domainOptions" />
      </a-form-item>
      <div class="form-pair">
        <a-form-item label="提供端" html-for="public-provider" required>
          <a-select id="public-provider" v-model:value="draft.provider" :options="providerOptions" />
        </a-form-item>
        <a-form-item label="目标地址" html-for="public-target" required>
          <a-input id="public-target" v-model:value="draft.target" placeholder="127.0.0.1:8080" />
        </a-form-item>
      </div>
      <template v-if="draft.kind === 'http'">
        <div class="form-pair">
          <a-form-item label="路径前缀" html-for="public-path">
            <a-input id="public-path" v-model:value="draft.path" placeholder="/" />
          </a-form-item>
          <a-form-item label="转发 Host" html-for="public-rewrite-host">
            <a-input id="public-rewrite-host" v-model:value="draft.rewriteHost" placeholder="留空保留原 Host" />
          </a-form-item>
        </div>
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
        <a-form-item>
          <Checkbox v-model:checked="draft.forceHttps" :disabled="!endpoints.https_terminate && !draft.forceHttps">
            将 HTTP 重定向到 HTTPS 终止入口
          </Checkbox>
        </a-form-item>
      </template>
      <a-form-item v-if="draft.kind === 'tcpmux'">
        <Checkbox v-model:checked="draft.passthrough">向目标转发 CONNECT 握手</Checkbox>
      </a-form-item>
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
      <Checkbox v-model:checked="draft.enabled">启用路由</Checkbox>
    </a-form>
  </a-modal>
</template>

<style scoped>
.public-route-form { margin-top: 12px; }
.form-pair { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 12px; }
@media (max-width: 560px) { .form-pair { grid-template-columns: minmax(0, 1fr); gap: 0; } }
</style>
