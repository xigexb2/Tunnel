<script setup lang="ts">
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { computed, reactive, ref, useId, watch } from 'vue'
import { getPublicDomains, type PublicDomain } from '../public-api'
import { routeIngressPorts, saveRouteIngress, type RouteIngress, type RouteKind } from './route-ingress-api'
import { validPort } from '../../operations/mapping-editor/mapping-target'

const props = defineProps<{ current?: RouteIngress; owner: string; hasPaths: boolean }>()
const emit = defineEmits<{ saved: [row: RouteIngress]; close: [] }>()
const draft = reactive<{ label: string; host: string; kind: RouteKind; port?: number }>({
  label: props.current?.label ?? '', host: props.current?.host ?? '',
  kind: props.current?.kind ?? 'ws', port: props.current?.port,
})
const locked = computed(() => Boolean(props.current && props.hasPaths))
const domains = ref<PublicDomain[]>([])
const listeners = ref<Record<RouteKind, number[]>>()
const busy = ref(false)
const loading = ref(false)
const loadingError = ref('')
const error = ref('')
const formId = 'route-entry-form-' + useId()
const reload = ref(0)
const protocols = [{ value: 'ws', label: 'WS' }, { value: 'wss', label: 'WSS' }]
const eligibleDomains = computed(() => domains.value.filter(row => row.owner === props.owner && !row.host.startsWith('*.')))
const domainOptions = computed(() => eligibleDomains.value.map(row => ({
  value: row.host, label: row.host,
  disabled: draft.kind === 'wss' && (!row.certificate || row.certificate.expires_at * 1000 <= Date.now()),
})))
const eligiblePorts = computed(() => listeners.value?.[draft.kind] ?? [])
const ports = computed(() => eligiblePorts.value.map(value => ({ value, label: String(value) })))
const dirty = computed(() => draft.label.trim() !== (props.current?.label ?? '') || draft.host !== (props.current?.host ?? '')
  || draft.kind !== (props.current?.kind ?? 'ws') || draft.port !== (props.current?.port ?? eligiblePorts.value[0]))

watch([() => props.owner, reload], async ([owner], _, cleanup) => {
  const request = new AbortController()
  cleanup(() => request.abort())
  if (!owner || locked.value) return
  loading.value = true
  loadingError.value = ''
  try {
    const [catalog, configured] = await Promise.all([getPublicDomains(request.signal), routeIngressPorts(request.signal)])
    if (request.signal.aborted) return
    domains.value = catalog
    listeners.value = configured
    if (!eligiblePorts.value.some(port => port === draft.port)) draft.port = eligiblePorts.value[0]
  } catch (reason) {
    if (!request.signal.aborted) loadingError.value = reason instanceof Error ? reason.message : '入口资源加载失败'
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}, { immediate: true })
watch(() => draft.kind, () => {
  draft.port = eligiblePorts.value[0]
  if (domainOptions.value.find(row => row.value === draft.host)?.disabled) draft.host = ''
})

async function save() {
  if (busy.value || loading.value) return
  error.value = ''
  const label = draft.label.trim()
  const { host, kind, port } = draft
  if (!label || !host || !validPort(port)) {
    error.value = !label ? '请输入入口名称' : !host ? '请选择入口域名' : '请选择外部监听端口'
    return
  }
  busy.value = true
  try {
    emit('saved', await saveRouteIngress({ label, host, kind, port }, props.current))
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '路由入口保存失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer :title="current ? '编辑路由入口' : '新建路由穿透'" :width="520" :busy="busy" :dirty="dirty"
    @close="!busy && emit('close')">
    <a-form :id="formId" layout="vertical" class="route-entry-form" @submit="save">
      <div v-if="error || loadingError" class="route-entry-feedback">
        <a-alert type="error" show-icon :message="error || loadingError" />
        <a-button v-if="loadingError" :disabled="loading" @click="reload += 1">重新加载入口资源</a-button>
      </div>
      <a-form-item label="入口名称" html-for="route-ingress-label" required>
        <a-input id="route-ingress-label" v-model:value="draft.label" :maxlength="60" :disabled="busy" />
      </a-form-item>
      <a-alert v-if="locked" type="info" show-icon message="先删除入口下的 URL 路径，才能更改域名、协议或端口。" />
      <div class="route-entry-fields">
        <a-form-item label="入口协议" html-for="route-ingress-kind" required>
          <a-select id="route-ingress-kind" v-model:value="draft.kind" :options="protocols" :disabled="busy || locked" />
        </a-form-item>
        <a-form-item label="外部端口" html-for="route-ingress-port" required>
          <a-input v-if="locked" id="route-ingress-port" :value="String(draft.port)" disabled />
          <a-select v-else id="route-ingress-port" v-model:value="draft.port" :options="ports" :loading="loading" :disabled="busy"
            placeholder="选择已登记的监听端口" not-found-content="请配置网关监听，并在端口资源中登记和授权" />
        </a-form-item>
      </div>
      <a-form-item label="域名" html-for="route-ingress-domain" required
        :extra="draft.kind === 'wss' ? 'WSS 域名须在域名与证书页面上传有效证书。' : undefined">
        <a-input v-if="locked" id="route-ingress-domain" :value="draft.host" disabled />
        <a-select v-else id="route-ingress-domain" v-model:value="draft.host" :options="domainOptions" :loading="loading" :disabled="busy"
          show-search option-filter-prop="label" placeholder="选择已登记域名" not-found-content="当前账号暂无已登记域名" />
      </a-form-item>
      <p v-if="!locked" class="entry-help">保存后，在入口详情添加 URL 路径和内网目标。</p>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" html-type="submit" :form="formId" :loading="busy" :disabled="loading">保存入口</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.route-entry-form, .route-entry-feedback { display: grid; gap: 16px; }
.route-entry-feedback { gap: 10px; justify-items: start; }
.route-entry-feedback > .ant-alert { justify-self: stretch; }
.route-entry-form :deep(.ant-form-item) { min-inline-size: 0; margin: 0; }
.route-entry-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.entry-help { color: var(--console-muted); margin: 0; }
@media (max-width: 480px) {
  .route-entry-fields { grid-template-columns: minmax(0, 1fr); }
}
</style>
